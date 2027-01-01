package daemon

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"jailops.net/jailops/internal/store"
	"jailops.net/jailops/internal/sys/zfs"
)

// Housekeeping deletes by the clock: expired tokens and sessions, the audit log past its retention, old operations, the
// snapshots of upgrades and deletes past theirs. A daemon that starts with the clock far ahead (a wrong RTC, a restored
// VM image, ntpd not run yet) would delete all of that for good, and nothing brings it back when ntpd sets the clock
// right. So a pass first compares the clock with the time of the last pass it recorded: more than clockJump ahead, it
// prunes nothing and says so, until the daemon has run for clockGrace on the new time (its own monotonic clock, which
// a step of the wall clock does not move). A wrong clock is set right within that day; a host that was really off for
// a long time prunes a day late.

// housekeptKey is the meta key of the time of the last housekeeping pass that pruned.
const housekeptKey = "housekeeping_at"

const (
	// clockJump is how far ahead of the last pass the clock may be for a pass to prune. Passes run every hour, so more
	// is a host that was off, or a clock that is wrong.
	clockJump = 24 * time.Hour
	// preDeleteRetention is how long a snapshot of the state dataset taken before a delete is kept (as long as the
	// snapshot of an upgrade).
	preDeleteRetention = 14 * 24 * time.Hour
)

// clockGrace is how long the daemon runs on a clock far ahead of the last pass before housekeeping prunes on it.
var clockGrace = 24 * time.Hour

// clockAhead says why housekeeping must not prune at now ("" when it may). The reference is the last pass recorded,
// or, before the first pass of this release, the newest entry of the audit log.
func (d *Daemon) clockAhead(ctx context.Context, now time.Time) string {
	ref := d.lastPass(ctx)
	if ref.IsZero() || now.Sub(ref) <= clockJump {
		d.jumpSeen = time.Time{}
		return ""
	}
	if d.jumpSeen.IsZero() {
		d.jumpSeen = time.Now()
	}
	if time.Since(d.jumpSeen) >= clockGrace {
		return ""
	}
	return fmt.Sprintf("the clock is %s ahead of the last housekeeping pass (%s): on a clock that is wrong, the pruning would delete valid tokens, the audit log and snapshots for good; "+
		"it prunes once the clock is set right, or after the daemon has run %s on this time (a host that was off for long)",
		now.Sub(ref).Round(time.Hour), ref.UTC().Format(time.RFC3339), clockGrace)
}

// lastPass is the time of the last pass that pruned, or, before the first pass of this release, of the newest entry of
// the audit log (zero when there is neither).
func (d *Daemon) lastPass(ctx context.Context) time.Time {
	var ref time.Time
	if v, err := d.db.Meta.Get(ctx, housekeptKey); err == nil {
		ref, _ = time.Parse(time.RFC3339Nano, v)
	}
	if ref.IsZero() {
		if l, err := d.db.Audit.List(ctx, store.AuditFilter{Limit: 1}); err == nil && len(l) == 1 {
			ref = l[0].Time
		}
	}
	return ref
}

// notePass records now as the time of the last pass. It never moves the record back: a clock that starts in the past
// (a dead RTC battery) would make the right time, once ntpd sets it, look like a jump ahead.
func (d *Daemon) notePass(ctx context.Context, now time.Time) {
	if ref := d.lastPass(ctx); !ref.IsZero() && !now.After(ref) {
		return
	}
	if err := d.db.Meta.Set(ctx, housekeptKey, now.UTC().Format(time.RFC3339Nano)); err != nil {
		d.log.Warn("housekeeping: the time of the pass could not be recorded", "err", err)
	}
}

// prunePreDelete destroys the snapshots of the state dataset that a delete of a stored object took (jo-pre-delete-NANOS)
// once preDeleteRetention has passed.
func (d *Daemon) prunePreDelete(ctx context.Context, now time.Time) {
	if d.clients == nil || d.clients.ZFS == nil {
		return
	}
	ds := d.cfg.Dataset + "/state"
	list, err := d.clients.ZFS.List(ctx, zfs.ListOpts{Root: ds, Types: []string{"snapshot"}, Depth: 1})
	if err != nil {
		return
	}
	for _, s := range list {
		_, snap, _ := strings.Cut(s.Name, "@")
		n, ok := strings.CutPrefix(snap, "jo-pre-delete-")
		if !ok {
			continue
		}
		nanos, err := strconv.ParseInt(n, 10, 64)
		if err != nil || now.Sub(time.Unix(0, nanos)) < preDeleteRetention {
			continue
		}
		if err := d.clients.ZFS.Destroy(ctx, s.Name, zfs.DestroyOpts{}); err != nil {
			d.log.Warn("housekeeping: a snapshot taken before a delete could not be removed", "snapshot", s.Name, "err", err)
		}
	}
}
