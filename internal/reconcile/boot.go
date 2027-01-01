package reconcile

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"jailops.net/jailops/sdk/api"
)

// StartOrder returns the jails to start, in order, given the jails and the set already running (the rules are those
// of api.BootOrder, which the boot plan of the API shares).
func StartOrder(jails []JailDesired, running map[string]bool) (order []string, skipped map[string]string) {
	nodes := make([]api.BootNode, len(jails))
	for i, j := range jails {
		nodes[i] = api.BootNode{Key: j.Name, Boot: j.Boot}
	}
	return api.BootOrder(nodes, running)
}

// hostBooted says whether the host booted since the boot pass last ran (and records the boot it ran for): a daemon that
// starts again on a host that stayed up leaves the jails as they are.
//
// The boot is told by kern.boot_id, which the kernel draws at random on every boot: a reboot a few seconds after the
// previous boot is a new boot, and a clock set by hours is not. The record is the reading of kern.boottime on its first
// line and "boot_id HEX" on the second. Without a boot identity (a record of an earlier release, a host that has none)
// the two readings of kern.boottime decide (sameBoot, rebootedSince).
func (r *Reconciler) hostBooted(ctx context.Context) bool {
	f := r.cfg.BootStateFile
	if f == "" {
		return true
	}
	prev, err := os.ReadFile(f)
	known := err == nil
	prevTime, prevID := parseBootRecord(string(prev))
	bt, id := "", ""
	if r.env.Sysctl != nil {
		bt, _ = r.env.Sysctl(ctx, "kern.boottime")
	}
	if r.env.BootID != nil {
		id, _ = r.env.BootID(ctx)
	}
	bt, id = strings.TrimSpace(bt), strings.TrimSpace(id)
	if bt == "" && id == "" {
		// the boot of the host cannot be read: a first start still boots the jails, a later one does not
		return !known
	}
	record := bt + "\n"
	if id != "" {
		record += "boot_id " + id + "\n"
	}
	var same bool
	switch {
	case !known:
	case id != "" && prevID != "":
		same = id == prevID
	default:
		same = bt != "" && sameBoot(prevTime, bt) && !r.rebootedSince(f, bt)
	}
	if same {
		r.log.Info("the daemon started again on a host that stayed up: no jail is started at boot")
		if string(prev) != record { // the clock was set, or the record had no boot identity yet: keep the new reading
			_ = os.WriteFile(f, []byte(record), 0o600)
		}
		return false
	}
	if err := os.WriteFile(f, []byte(record), 0o600); err != nil {
		r.log.Warn("the boot of the host could not be recorded", "err", err)
	}
	return true
}

// parseBootRecord reads the record hostBooted writes: the reading of kern.boottime and the boot identity ("" when the
// record has none).
func parseBootRecord(s string) (boottime, id string) {
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if v, ok := strings.CutPrefix(l, "boot_id "); ok {
			id = strings.TrimSpace(v)
		} else if l != "" && boottime == "" {
			boottime = l
		}
	}
	return boottime, id
}

func (r *Reconciler) bootPass(ctx context.Context, des Desired, obs *Observed, rep *Report, now time.Time) {
	running := map[string]bool{}
	for n := range obs.Running {
		running[n] = true
	}
	order, skipped := StartOrder(des.Jails, running)
	r.mu.Lock()
	for n, why := range skipped {
		r.bootCond[n] = cond(CondBoot, false, "NotStarted", why, now)
		rep.Failures["jail/"+n] = why
	}
	r.mu.Unlock()
	failed := map[string]bool{}
	by := map[string]JailDesired{}
	for _, j := range des.Jails {
		by[j.Name] = j
	}
	for _, name := range order {
		blocked := ""
		for _, d := range by[name].Boot.Depends {
			if failed[d] {
				blocked = d
			}
		}
		if blocked != "" {
			failed[name] = true
			r.setBootCond(name, cond(CondBoot, false, "DependencyFailed", fmt.Sprintf("dependency %q did not start", blocked), now))
			continue
		}
		if err := r.env.Actions.StartJail(ctx, name); err != nil {
			failed[name] = true
			if api.IsCode(err, api.CodeLocked) {
				// Not a failure: the jail waits for the passphrase of an encrypted volume and starts after its unlock.
				r.setBootCond(name, cond(CondBoot, false, "Locked", "waiting for the passphrase of an encrypted volume (jailops volume unlock)", now))
				continue
			}
			rep.Failures["jail/"+name] = err.Error()
			r.setBootCond(name, cond(CondBoot, false, "StartFailed", err.Error(), now))
			r.mu.Lock()
			r.bootRetry[name] = bootTry{n: 1, at: now}
			r.mu.Unlock()
			continue
		}
		rep.Started = append(rep.Started, name)
		r.setBootCond(name, cond(CondBoot, true, "Started", "started at boot", now))
	}
}

// BootLate is told the jails that became known after the daemon started (their storage could not be read then and can
// now). The next pass starts those with boot.autostart as the boot pass would have (latePass), when this daemon ran
// the boot pass for a boot of the host; after a restart of the daemon on a host that stayed up, nothing is started.
func (r *Reconciler) BootLate(names []string) {
	if len(names) == 0 {
		return
	}
	r.mu.Lock()
	for _, n := range names {
		r.late[n] = true
	}
	r.mu.Unlock()
	r.Kick()
}

// bootTry is how often a jail was tried at boot and when it was tried last.
type bootTry struct {
	n  int
	at time.Time
}

const (
	// bootRetries is how many times in all a jail is tried at boot: the first try of the boot pass and the retries of
	// the passes after it.
	bootRetries = 4
	// bootRetryGap is the least time between two tries of one jail.
	bootRetryGap = 10 * time.Second
)

// bootRetryPass tries the jails again whose start at boot failed: a failure of the fail-closed checks (the host's
// addresses could not be read once, pf answered slowly) passes, and the jail would otherwise stay down until somebody
// started it by hand. A jail that is running by now, that no longer wants to start at boot or that is waiting for its
// passphrase is dropped from the list; one that fails the last time keeps the StartFailed condition.
func (r *Reconciler) bootRetryPass(ctx context.Context, des Desired, obs *Observed, rep *Report, now time.Time) {
	r.mu.Lock()
	due := map[string]bootTry{}
	for n, t := range r.bootRetry {
		due[n] = t
	}
	r.mu.Unlock()
	if len(due) == 0 {
		return
	}
	by := map[string]JailDesired{}
	for _, j := range des.Jails {
		by[j.Name] = j
	}
	names := make([]string, 0, len(due))
	for n := range due {
		names = append(names, n)
	}
	sort.Strings(names)
	drop := func(n string) {
		r.mu.Lock()
		delete(r.bootRetry, n)
		r.mu.Unlock()
	}
	for _, n := range names {
		t := due[n]
		j, ok := by[n]
		if _, up := obs.Running[n]; !ok || up || !j.Boot.Autostart {
			drop(n)
			continue
		}
		if now.Sub(t.at) < bootRetryGap {
			continue
		}
		if err := r.env.Actions.StartJail(ctx, n); err != nil {
			t.n++
			t.at = now
			if api.IsCode(err, api.CodeLocked) || t.n >= bootRetries {
				drop(n)
			} else {
				r.mu.Lock()
				r.bootRetry[n] = t
				r.mu.Unlock()
			}
			r.setBootCond(n, cond(CondBoot, false, "StartFailed", fmt.Sprintf("%v (try %d of %d)", err, t.n, bootRetries), now))
			rep.Failures["jail/"+n] = err.Error()
			continue
		}
		drop(n)
		rep.Started = append(rep.Started, n)
		r.setBootCond(n, cond(CondBoot, true, "Started", fmt.Sprintf("started at boot (try %d)", t.n+1), now))
	}
}

const (
	// outsideRestarts is how many times within outsideWindow a jail with boot.autostart is started again after it was
	// stopped outside JailOps; one that goes away more often is left stopped (a crash loop, or an operator who means it).
	outsideRestarts = 3
	outsideWindow   = time.Hour
)

// outsidePass asks about every jail the pass did not find running whether it was stopped outside JailOps
// (StopWatcher), and starts a jail with boot.autostart again when the loop starts jails at all (reconcile.autostart):
// what the host started at boot comes back after a stop nobody asked JailOps for, in the order of the boot and with the
// jails it depends on. It returns the jails it started.
func (r *Reconciler) outsidePass(ctx context.Context, des Desired, obs *Observed, rep *Report, now time.Time) []string {
	sw, ok := r.env.Actions.(StopWatcher)
	if !ok {
		return nil
	}
	want := map[string]bool{}
	for _, j := range des.Jails {
		if _, up := obs.Running[j.Name]; up || j.Problem != "" || !sw.StoppedOutside(ctx, j.Name) {
			continue
		}
		if !j.Boot.Autostart || !r.cfg.Autostart {
			continue
		}
		r.mu.Lock()
		var recent []time.Time
		for _, t := range r.outside[j.Name] {
			if now.Sub(t) < outsideWindow {
				recent = append(recent, t)
			}
		}
		again := len(recent) < outsideRestarts
		if again {
			recent = append(recent, now)
		}
		r.outside[j.Name] = recent
		r.mu.Unlock()
		if !again {
			why := fmt.Sprintf("stopped outside JailOps %d times within %s: not started again (start it by hand once the cause is fixed)", outsideRestarts+1, outsideWindow)
			r.setBootCond(j.Name, cond(CondBoot, false, "NotStarted", why, now))
			rep.Failures["jail/"+j.Name] = why
			continue
		}
		want[j.Name] = true
	}
	if len(want) == 0 {
		return nil
	}
	return r.startInBootOrder(ctx, des, obs, want, rep, now, "started again: it was stopped outside JailOps")
}

// latePass starts the jails with boot.autostart that BootLate was told of, when this daemon ran the boot pass for a
// boot of the host: as the boot pass would have, in its order and with the jails they depend on. A jail the pass does not
// know yet (it became known while the pass ran) waits for the next pass.
func (r *Reconciler) latePass(ctx context.Context, des Desired, obs *Observed, rep *Report, now time.Time) []string {
	r.mu.Lock()
	booted := r.booted
	want := map[string]bool{}
	for _, j := range des.Jails {
		if !r.late[j.Name] {
			continue
		}
		delete(r.late, j.Name)
		if booted && r.cfg.Autostart && j.Boot.Autostart {
			want[j.Name] = true
		}
	}
	if !booted {
		clear(r.late)
	}
	r.mu.Unlock()
	if len(want) == 0 {
		return nil
	}
	return r.startInBootOrder(ctx, des, obs, want, rep, now, "started at boot, once its storage could be read")
}

// startInBootOrder starts the jails of want that are not running, each after the jails in its boot.depends, in the order
// of the boot pass (StartOrder): a dependency starts also without autostart of its own, and a jail whose dependency did
// not start is not started. A start that fails is tried again by the retries of the boot pass. ok is the message of the
// Autostart condition of a jail that started; it returns the jails started.
func (r *Reconciler) startInBootOrder(ctx context.Context, des Desired, obs *Observed, want map[string]bool, rep *Report, now time.Time, ok string) []string {
	running := map[string]bool{}
	for n := range obs.Running {
		running[n] = true
	}
	order, skipped := StartOrder(des.Jails, running)
	by := map[string]JailDesired{}
	for _, j := range des.Jails {
		by[j.Name] = j
	}
	need := map[string]bool{}
	var add func(string)
	add = func(n string) {
		if need[n] {
			return
		}
		need[n] = true
		for _, d := range by[n].Boot.Depends {
			add(d)
		}
	}
	for n := range want {
		add(n)
	}
	for n, why := range skipped {
		if want[n] {
			r.setBootCond(n, cond(CondBoot, false, "NotStarted", why, now))
			rep.Failures["jail/"+n] = why
		}
	}
	var started []string
	failed := map[string]bool{}
	for _, name := range order {
		if !need[name] {
			continue
		}
		blocked := ""
		for _, d := range by[name].Boot.Depends {
			if failed[d] {
				blocked = d
			}
		}
		if blocked != "" {
			failed[name] = true
			r.setBootCond(name, cond(CondBoot, false, "DependencyFailed", fmt.Sprintf("dependency %q did not start", blocked), now))
			continue
		}
		if err := r.env.Actions.StartJail(ctx, name); err != nil {
			failed[name] = true
			if api.IsCode(err, api.CodeLocked) {
				r.setBootCond(name, cond(CondBoot, false, "Locked", "waiting for the passphrase of an encrypted volume (jailops volume unlock)", now))
				continue
			}
			rep.Failures["jail/"+name] = err.Error()
			r.setBootCond(name, cond(CondBoot, false, "StartFailed", err.Error(), now))
			r.mu.Lock()
			r.bootRetry[name] = bootTry{n: 1, at: now}
			r.mu.Unlock()
			continue
		}
		started = append(started, name)
		rep.Started = append(rep.Started, name)
		r.setBootCond(name, cond(CondBoot, true, "Started", ok, now))
	}
	return started
}

func (r *Reconciler) setBootCond(name string, c api.Condition) {
	r.mu.Lock()
	r.bootCond[name] = c
	r.mu.Unlock()
}

// rebootedSince says whether the host booted again after the boot reading in file f was recorded, although the two
// readings of kern.boottime are within the tolerance of sameBoot (a host that rebooted twice in ten minutes). A host that
// stayed up has been up at least as long as it is since the file was written; a host that rebooted since has been up for
// less. The minute of slack covers the clock being set a little between the two readings.
func (r *Reconciler) rebootedSince(f, id string) bool {
	m := bootSecRE.FindStringSubmatch(id)
	fi, err := os.Stat(f)
	if m == nil || err != nil || r.env.Clock == nil {
		return false
	}
	boot, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return false
	}
	now := r.env.Clock.Now()
	uptime := now.Unix() - boot
	since := int64(now.Sub(fi.ModTime()).Seconds())
	return uptime+60 < since
}

var bootSecRE = regexp.MustCompile(`sec = (\d+)`)

// sameBoot says whether two readings of kern.boottime are the same boot of the host. FreeBSD moves the boot time when
// the clock is set (ntpd, ntpdate), so the readings of one boot can differ by the step; a host that rebooted was down
// for longer than ten minutes between two readings.
func sameBoot(prev, now string) bool {
	if prev == now {
		return true
	}
	a, b := bootSecRE.FindStringSubmatch(prev), bootSecRE.FindStringSubmatch(now)
	if a == nil || b == nil {
		return false
	}
	x, err1 := strconv.ParseInt(a[1], 10, 64)
	y, err2 := strconv.ParseInt(b[1], 10, 64)
	if err1 != nil || err2 != nil {
		return false
	}
	d := x - y
	if d < 0 {
		d = -d
	}
	return d <= 600
}
