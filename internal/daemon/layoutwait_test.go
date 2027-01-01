package daemon

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"jailops.net/jailops/internal/sys/zfs"
	"jailops.net/jailops/sdk/api"
)

// awayRoot is the root helper's answer while the pool of the JailOps dataset is not imported: the root is inactive and
// every name below it is outside every registered storage root.
type awayRoot struct {
	zfs.Client
	away *atomic.Bool
}

func (z awayRoot) Exists(ctx context.Context, n string) (bool, error) {
	if z.away.Load() {
		return false, api.Errorf(api.CodeForbidden, "dataset %q is outside every registered storage root", n)
	}
	return z.Client.Exists(ctx, n)
}

// The pool of the JailOps dataset was not imported at boot. The daemon neither exits with a message that points away
// from the cause nor starts again every ten seconds: it says the cause the root helper names (the pool is not imported)
// and how to fix it, at most once a minute, and goes on by itself once the pool is imported.
func TestDaemonWaitsForAPoolThatIsNotImported(t *testing.T) {
	away := &atomic.Bool{}
	away.Store(true)
	z := awayRoot{Client: zfs.NewFake("jopsci"), away: away}
	cfg := Config{Dataset: "jopsci/jailops", MountBase: "/var/jailops"}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	var asked atomic.Int32
	verify := func(context.Context, string) error {
		asked.Add(1)
		if away.Load() {
			return api.Errorf(api.CodeNotFound, "pool %q is not imported", "jopsci")
		}
		return nil
	}
	now := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	var waits []time.Duration
	wait := func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		now = now.Add(d)
		if len(waits) == 12 {
			away.Store(false) // zpool import jopsci
		}
		return nil
	}
	if err := waitForLayout(context.Background(), z, cfg, verify, log, func() time.Time { return now }, wait); err != nil {
		t.Fatalf("the daemon did not go on after the pool was imported: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "not imported") || !strings.Contains(out, "zpool import jopsci") {
		t.Fatalf("the log does not name the cause and the fix:\n%s", out)
	}
	if strings.Contains(out, "outside every registered storage root") {
		t.Errorf("the log still points away from the cause:\n%s", out)
	}
	var total time.Duration
	for _, d := range waits {
		total += d
	}
	lines := strings.Count(out, "level=ERROR")
	if max := int(total/time.Minute) + 1; lines > max {
		t.Errorf("%d error lines in %v of waiting: more than one a minute\n%s", lines, total, out)
	}
	if last := waits[len(waits)-1]; last < 30*time.Second {
		t.Errorf("the waits do not back off: %v", waits)
	}
	if asked.Load() == 0 {
		t.Error("the root helper was never asked to verify the root again")
	}
}

// Ending the daemon (SIGTERM) ends the wait.
func TestWaitForLayoutEndsWithTheDaemon(t *testing.T) {
	away := &atomic.Bool{}
	away.Store(true)
	z := awayRoot{Client: zfs.NewFake("jopsci"), away: away}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := waitForLayout(ctx, z, Config{Dataset: "jopsci/jailops", MountBase: "/var/jailops"},
		func(context.Context, string) error {
			return api.Errorf(api.CodeNotFound, "pool %q is not imported", "jopsci")
		},
		slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), time.Now, sleepCtx)
	if err == nil || !strings.Contains(err.Error(), "not imported") {
		t.Fatalf("a wait the daemon's end cut off: %v", err)
	}
}

// The hint follows the cause the root helper gives: a dataset that is not marked for JailOps is not fixed by a zpool
// import.
func TestWaitForLayoutHintFollowsTheCause(t *testing.T) {
	away := &atomic.Bool{}
	away.Store(true)
	z := awayRoot{Client: zfs.NewFake("jopsci"), away: away}
	var buf bytes.Buffer
	verify := func(context.Context, string) error {
		return api.Errorf(api.CodeForbidden, "dataset jopsci/jailops does not carry jailops:managed=on locally").WithHint("mark the empty dataset first: zfs set jailops:managed=on jopsci/jailops")
	}
	wait := func(context.Context, time.Duration) error { away.Store(false); return nil }
	if err := waitForLayout(context.Background(), z, Config{Dataset: "jopsci/jailops", MountBase: "/var/jailops"}, verify,
		slog.New(slog.NewTextHandler(&buf, nil)), time.Now, wait); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); strings.Contains(out, "zpool import") || !strings.Contains(out, `hint="mark the empty dataset first`) {
		t.Fatalf("hint for a dataset that is not marked:\n%s", out)
	}
}
