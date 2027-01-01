package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"jailops.net/jailops/internal/store"
	"jailops.net/jailops/internal/sys/zfs"
	"jailops.net/jailops/sdk/api"
)

// clockHost is a daemon's database and state dataset with a valid token, two days of audit log, an operation of
// yesterday, a snapshot taken before a delete yesterday and a housekeeping pass an hour ago, at the real time real.
func clockHost(t *testing.T, real time.Time, now *time.Time) (*Daemon, *bytes.Buffer) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "jailops.db"), store.Options{Now: func() time.Time { return *now }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	h := sha256.Sum256([]byte("tok"))
	if err := db.Tokens.Create(ctx, store.Token{ID: "t1", Name: "monitor", Hash: h[:], Permission: "readonly", ExpiresAt: real.Add(90 * 24 * time.Hour), Global: true}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3000; i++ {
		if _, err := db.Audit.Append(ctx, store.AuditEntry{Time: real.Add(-time.Duration(3000-i) * time.Minute), Actor: "admin", Method: "POST", Route: "/x", Result: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	z := zfs.NewFake("tank")
	for _, ds := range []string{"tank/jailops", "tank/jailops/state"} {
		if err := z.Create(ctx, zfs.CreateOpts{Name: ds}); err != nil {
			t.Fatal(err)
		}
	}
	snap := fmt.Sprintf("tank/jailops/state@jo-pre-delete-%d", real.Add(-24*time.Hour).UnixNano())
	if err := z.Snapshot(ctx, zfs.SnapshotOpts{Names: []string{snap}}); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	d := &Daemon{cfg: Config{Dataset: "tank/jailops", DataDir: dir}, db: db, clients: &Clients{ZFS: z},
		log: slog.New(slog.NewTextHandler(&log, nil)), opts: Options{Now: func() time.Time { return *now }}}
	if err := db.Meta.Set(ctx, housekeptKey, real.Add(-time.Hour).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	return d, &log
}

func auditCount(t *testing.T, db *store.Store) int {
	t.Helper()
	l, err := db.Audit.List(context.Background(), store.AuditFilter{Limit: 10000})
	if err != nil {
		t.Fatal(err)
	}
	return len(l)
}

func preDeleteSnaps(t *testing.T, d *Daemon) int {
	t.Helper()
	l, err := d.clients.ZFS.List(context.Background(), zfs.ListOpts{Root: "tank/jailops/state", Types: []string{"snapshot"}, Depth: 1})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range l {
		if strings.Contains(s.Name, "@jo-pre-delete-") {
			n++
		}
	}
	return n
}

// The daemon starts with the clock ten years ahead (a wrong RTC, a restored VM image, ntpd not run yet). Housekeeping
// would take every token, the audit log but its newest 1000 entries, the operations and the snapshots for expired, and
// nothing brings them back when the clock is set right. It prunes nothing while the clock is far ahead of its last pass,
// and says so.
func TestHousekeepingOnAClockTenYearsAheadPrunesNothing(t *testing.T) {
	real := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	now := real
	d, log := clockHost(t, real, &now)
	ctx := context.Background()
	now = real.AddDate(10, 0, 0)
	var audited time.Time
	d.housekeepingPass(ctx, &audited)
	now = real // ntpd sets it back
	if _, err := d.db.Tokens.Get(ctx, "t1"); err != nil {
		t.Errorf("the valid token is gone: %v", err)
	}
	if n := auditCount(t, d.db); n != 3000 {
		t.Errorf("the audit log holds %d entries of 3000", n)
	}
	if n := preDeleteSnaps(t, d); n != 1 {
		t.Errorf("the snapshot taken before a delete yesterday is gone")
	}
	if ents, _ := os.ReadDir(filepath.Join(d.cfg.DataDir, "backups")); len(ents) != 0 {
		t.Errorf("a copy of the database was named by the wrong date: %v", ents)
	}
	if !strings.Contains(log.String(), "nothing is pruned") {
		t.Errorf("the log does not say why nothing was pruned:\n%s", log)
	}
	// the clock right again: housekeeping prunes as before
	d.housekeepingPass(ctx, &audited)
	if _, err := d.db.Tokens.Get(ctx, "t1"); err != nil {
		t.Errorf("the valid token is gone after a pass on the right clock: %v", err)
	}
}

// A host that was really off for a long time is not held for good: once the daemon has run a day on the new time,
// housekeeping prunes again.
func TestHousekeepingAfterALongDowntimePrunesAfterADay(t *testing.T) {
	real := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	now := real
	d, _ := clockHost(t, real, &now)
	ctx := context.Background()
	now = real.AddDate(1, 0, 0) // off for a year
	var audited time.Time
	d.housekeepingPass(ctx, &audited)
	if _, err := d.db.Tokens.Get(ctx, "t1"); err != nil {
		t.Fatalf("pruned at once after a jump of a year: %v", err)
	}
	d.jumpSeen = time.Now().Add(-clockGrace) // a day of the daemon's own (monotonic) time
	d.housekeepingPass(ctx, &audited)
	if _, err := d.db.Tokens.Get(ctx, "t1"); err == nil {
		t.Error("the token that expired during the downtime was not pruned a day later")
	}
}

// The snapshots of the state dataset taken before each delete of a stored object are removed after their retention,
// as the snapshots of upgrades are; the newer ones stay.
func TestPreDeleteSnapshotsArePruned(t *testing.T) {
	real := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	now := real
	d, _ := clockHost(t, real, &now)
	ctx := context.Background()
	old := fmt.Sprintf("tank/jailops/state@jo-pre-delete-%d", real.Add(-preDeleteRetention-time.Hour).UnixNano())
	if err := d.clients.ZFS.Snapshot(ctx, zfs.SnapshotOpts{Names: []string{old}}); err != nil {
		t.Fatal(err)
	}
	if n := preDeleteSnaps(t, d); n != 2 {
		t.Fatalf("snapshots before: %d", n)
	}
	var audited time.Time
	d.housekeepingPass(ctx, &audited)
	if ok, _ := d.clients.ZFS.Exists(ctx, old); ok {
		t.Error("a snapshot taken before a delete, older than its retention, was kept")
	}
	if n := preDeleteSnaps(t, d); n != 1 {
		t.Errorf("snapshots after: %d, want the one of yesterday", n)
	}
}

// A clock that starts in the past (a dead RTC battery) does not move the record of the last pass back: once ntpd sets it
// right, housekeeping goes on at once instead of taking the real time for a jump ahead.
func TestHousekeepingAfterAClockInThePast(t *testing.T) {
	real := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	now := real
	d, log := clockHost(t, real, &now)
	ctx := context.Background()
	var audited time.Time
	now = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	d.housekeepingPass(ctx, &audited)
	now = real.Add(time.Hour) // ntpd
	log.Reset()
	d.housekeepingPass(ctx, &audited)
	if strings.Contains(log.String(), "nothing is pruned") {
		t.Fatalf("housekeeping took the right clock for a jump ahead after a clock in the past:\n%s", log)
	}
}

// Deletes that run at once each get a snapshot of their own, also when the clock gives them the same time.
func TestSnapshotsBeforeConcurrentDeletesAreDistinct(t *testing.T) {
	real := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	now := real
	d, _ := clockHost(t, real, &now) // the clock stands still
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- d.snapshotState(api.KindNetwork, fmt.Sprint("n", i)) }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := preDeleteSnaps(t, d); n != 9 { // and the one of yesterday
		t.Fatalf("%d snapshots, want 9", n)
	}
	var audited time.Time
	now = real.Add(preDeleteRetention + time.Hour)
	d.db.Meta.Set(context.Background(), housekeptKey, now.Add(-time.Hour).UTC().Format(time.RFC3339Nano))
	d.housekeepingPass(context.Background(), &audited)
	if n := preDeleteSnaps(t, d); n != 0 {
		t.Fatalf("%d snapshots are left after their retention: the names no longer parse", n)
	}
}
