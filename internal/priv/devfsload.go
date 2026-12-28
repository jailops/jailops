package priv

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"jailops.net/jailops/internal/render"
	"jailops.net/jailops/internal/sys/run"
	"jailops.net/jailops/sdk/api"
)

// A jail that is given devices, and every Linux jail, mounts its /dev with a private devfs ruleset (jail.conf's
// devfs_ruleset). The kernel makes a ruleset number nobody loaded an empty one, and an empty ruleset hides nothing:
// the jail would see the host's whole /dev, raw disks included. And a rule applies to a device node when the node is
// made in a mount, not to the nodes already there, so a ruleset filled after the mount is too late. So the helper
// loads the rules itself when it is asked to create the jail, before jail(8) mounts anything, binds the number in the
// jail.conf and the fstab to the ruleset of the jail's own devices, and a jail whose ruleset is not in the kernel as it
// must be is not started. No command writes or empties the ruleset of a jail (customDevfs).

// devfsRun runs `devfs <args>` as the helper.
func (l *Local) devfsRun(ctx context.Context, args ...string) (string, error) {
	res, err := l.d.Runner.Run(ctx, run.Cmd{Name: "devfs", Args: args, Timeout: 20 * time.Second})
	if err != nil {
		if ee, ok := run.IsExit(err); ok {
			return string(res.Stdout), fmt.Errorf("devfs %s: %s", strings.Join(args, " "), strings.TrimSpace(ee.Stderr))
		}
		return string(res.Stdout), fmt.Errorf("devfs %s: %w", strings.Join(args, " "), err)
	}
	return string(res.Stdout), nil
}

// devfsSets returns the numbers of the rulesets the kernel has.
func (l *Local) devfsSets(ctx context.Context) (map[int]bool, error) {
	out, err := l.devfsRun(ctx, "rule", "showsets")
	if err != nil {
		return nil, err
	}
	sets := map[int]bool{}
	for _, f := range strings.Fields(out) {
		if n, err := strconv.Atoi(f); err == nil {
			sets[n] = true
		}
	}
	return sets, nil
}

// devfsRules returns the rules of a ruleset as `devfs rule -s N show` prints them, without their numbers.
func (l *Local) devfsRules(ctx context.Context, set string) ([]string, error) {
	out, err := l.devfsRun(ctx, "rule", "-s", set, "show")
	if err != nil {
		return nil, err
	}
	var rules []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		rules = append(rules, normalizeDevfsRule(strings.Join(f[1:], " ")))
	}
	return rules, nil
}

// normalizeDevfsRule makes the text of a rule comparable: single spaces, no quotes.
func normalizeDevfsRule(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "'", "")), " ")
}

// jailDevfsRuleset is the devfs ruleset of the jail described by rec: its number and the argument lists that load it.
// A FreeBSD jail without devices is on the stock ruleset and has no rules to load.
func jailDevfsRuleset(rec *jailRecord) (int, [][]string, error) {
	devices := render.SpecDevfsDevices(rec.Spec)
	if rec.Spec.OS == api.OSLinux {
		return render.LinuxDevfsRuleset(devices)
	}
	return render.DevfsRuleset(devices)
}

// stockDevfsLoaded says whether the kernel holds rules in the stock ruleset n (the devfs service loads them at boot).
func (l *Local) stockDevfsLoaded(ctx context.Context, n int) error {
	cur, err := l.devfsRules(ctx, strconv.Itoa(n))
	if err != nil {
		return err
	}
	if len(cur) == 0 {
		return api.Errorf(api.CodePreconditionFailed, "devfs: the stock ruleset %d holds no rules, so it would hide nothing: the jail is not started; start the devfs service first (service devfs restart)", n)
	}
	return nil
}

// loadDevfs puts the private devfs ruleset of the jail described by rec into the kernel and returns its number. A
// jail on the stock ruleset loads nothing. A ruleset that is in the kernel with exactly the jail's rules is left as it
// is: the number says which devices it holds, another jail with the same devices may mount it, and FreeBSD empties a
// ruleset a mounted devfs uses when it is deleted (keeping the empty set), so a device node made while it is reloaded
// would show in that jail for good.
func (l *Local) loadDevfs(ctx context.Context, rec *jailRecord) (int, error) {
	n, rules, err := jailDevfsRuleset(rec)
	if err != nil {
		return 0, invalid("devfs: %v", err)
	}
	if len(rules) == 0 {
		return n, nil
	}
	for _, r := range rules { // the rules are built from the allow-list; the helper's grammar still has the last word
		if err := devfsRuleOK(r[1:]); err != nil {
			return 0, err
		}
	}
	l.devfsMu.Lock()
	defer l.devfsMu.Unlock()
	have, err := l.devfsSets(ctx)
	if err != nil {
		return 0, err
	}
	for _, r := range rules {
		if len(r) == 7 && r[4] == "add" && r[5] == "include" {
			m, err := strconv.Atoi(r[6])
			if err == nil && !have[m] {
				return 0, api.Errorf(api.CodeInternal, "devfs: the stock ruleset %d is not loaded: the jail's /dev would not be hidden; start the devfs service first", m)
			}
			if err == nil {
				if err := l.stockDevfsLoaded(ctx, m); err != nil {
					return 0, err
				}
			}
		}
	}
	set := strconv.Itoa(n)
	var want []string // the rules the ruleset must hold, in order
	for _, r := range rules {
		want = append(want, normalizeDevfsRule(strings.Join(r[5:], " ")))
	}
	if have[n] {
		cur, err := l.devfsRules(ctx, set)
		if err != nil {
			return 0, err
		}
		if slices.Equal(cur, want) {
			return n, nil
		}
		if len(cur) != 0 {
			// other rules (an older version's): replaced when the kernel lets the set go; a set a mounted devfs keeps
			// alive is emptied and filled below
			_, _ = l.devfsRun(ctx, "rule", "-s", set, "delset")
			if cur, err = l.devfsRules(ctx, set); err != nil && !strings.Contains(err.Error(), "No such") {
				return 0, err
			}
			if len(cur) != 0 {
				return 0, api.Errorf(api.CodeInternal, "devfs ruleset %s exists with other rules than the jail's devices need, so the jail is not started: %v", set, cur)
			}
		}
	}
	for _, r := range rules {
		if _, err := l.devfsRun(ctx, r[1:]...); err != nil {
			_, _ = l.devfsRun(ctx, "rule", "-s", set, "delset")
			return 0, api.Errorf(api.CodeInternal, "devfs ruleset %s could not be loaded, so the jail is not started: %v", set, err)
		}
	}
	if have, err = l.devfsSets(ctx); err != nil {
		return 0, err
	}
	if !have[n] {
		return 0, api.Errorf(api.CodeInternal, "devfs ruleset %s is not in the kernel after loading it, so the jail is not started", set)
	}
	if cur, err := l.devfsRules(ctx, set); err != nil {
		return 0, err
	} else if !slices.Equal(cur, want) {
		return 0, api.Errorf(api.CodeInternal, "devfs ruleset %s holds %v after loading it, not %v, so the jail is not started", set, cur, want)
	}
	return n, nil
}

// checkDevfsForStart binds the devfs rulesets a jail's start mounts to the ones the helper loads for it: jail.conf's
// devfs_ruleset is the ruleset of the jail's own devices (loaded now, before jail(8) mounts /dev; the stock ruleset of
// jails for a jail that has none of its own), or one the operator listed in priv.conf (admin-devfs-ruleset); a stock or
// listed ruleset must hold rules.
// Every devfs line of the jail's fstab carries that same ruleset. conf is the text checkJailConf accepted, fstab the
// text of its mount.fstab ("" when it has none).
func (l *Local) checkDevfsForStart(ctx context.Context, jn JailName, conf, fstab string) error {
	v, ok := rawConfParam(conf, "devfs_ruleset")
	rs, err := strconv.Atoi(v)
	if !ok || err != nil {
		return forbidden("jail.conf of %s names no devfs ruleset: jail(8) would mount /dev with the stock one unchecked", jn.Internal())
	}
	for i, e := range parseFstab(fstab) {
		if e.typ == "devfs" && !slices.Equal(devfsRulesetOpts(e.opts), []string{"ruleset=" + v}) {
			return forbidden("fstab line %d: a devfs mount of the jail carries the jail's ruleset %d, once", i+1, rs)
		}
	}
	if slices.Contains(l.cfg.Admin.DevfsRulesets, rs) {
		return l.stockDevfsLoaded(ctx, rs)
	}
	rec, err := l.loadRecord(ctx, jn)
	if err != nil {
		return err
	}
	n, _, err := jailDevfsRuleset(rec)
	if err != nil {
		return invalid("devfs: %v", err)
	}
	// the stock ruleset only for a jail that has no ruleset of its own: it unhides nodes a private one leaves out
	if rs == render.DefaultDevfsRuleset && n == rs {
		return l.stockDevfsLoaded(ctx, rs)
	}
	if rs != n {
		return forbidden("jail.conf of %s: devfs ruleset %d is not the ruleset of the jail's devices (%d)", jn.Internal(), rs, n)
	}
	_, err = l.loadDevfs(ctx, rec)
	return err
}

// devfsRulesetOpts returns the ruleset= options of a mount's option string.
func devfsRulesetOpts(opts string) []string {
	var out []string
	for _, o := range strings.Split(opts, ",") {
		if strings.HasPrefix(o, "ruleset=") {
			out = append(out, o)
		}
	}
	return out
}

// checkBuildDevfs says that the ruleset of the image build jail is in the kernel with exactly the build rules, before a
// devfs is mounted with it: the daemon loads it (customDevfs), and a set that is empty or holds other rules would show
// the build jail more of the host's /dev.
func (l *Local) checkBuildDevfs(ctx context.Context) error {
	rules, err := render.LinuxDevfsRuleArgv(render.BuildDevfsRuleset, nil)
	if err != nil {
		return err
	}
	var want []string
	for _, r := range rules {
		want = append(want, normalizeDevfsRule(strings.Join(r[5:], " ")))
	}
	cur, err := l.devfsRules(ctx, strconv.Itoa(render.BuildDevfsRuleset))
	if err != nil {
		return err
	}
	if !slices.Equal(cur, want) {
		return forbidden("mount: devfs ruleset %d does not hold the rules of the build jail (%v)", render.BuildDevfsRuleset, cur)
	}
	return nil
}
