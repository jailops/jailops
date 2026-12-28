package priv

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"jailops.net/jailops/internal/render"
	"jailops.net/jailops/sdk/api"
)

func (h *hookEnv) devfsAdds() []string {
	var out []string
	for _, c := range h.devfsCmds {
		if strings.Contains(c, " add ") {
			out = append(out, c)
		}
	}
	return out
}

// create makes the jail through the helper with a jail.conf whose devfs_ruleset is n, as the daemon renders it, and
// removes it from the fake kernel again, so a test can start it once more.
func (h *hookEnv) create(t *testing.T, n int) error {
	t.Helper()
	conf := filepath.Join(h.cfg.ConfDir, "alpha_web.conf")
	mustWrite(t, conf, strings.Replace(h.goodConf(), "devfs_ruleset = 4;", fmt.Sprintf("devfs_ruleset = %d;", n), 1))
	err := h.local.Jails().Create(context.Background(), conf, "alpha_web")
	_ = h.jails.Remove(context.Background(), conf, "alpha_web")
	return err
}

func (h *hookEnv) created() bool {
	for _, c := range h.jails.Calls() {
		if c.Op == "create" {
			return true
		}
	}
	return false
}

// A jail on the stock ruleset loads nothing; the stock ruleset must hold its rules, or the jail is not created.
func TestCreatePlainFreeBSDJailLoadsNoDevfsRuleset(t *testing.T) {
	h := newHookEnv(t, api.OSFreeBSD, "10.20.0.12", "fd00:20::12")
	if err := h.create(t, 4); err != nil {
		t.Fatal(err)
	}
	if len(h.devfsAdds()) != 0 {
		t.Fatalf("a jail on the stock ruleset loaded %q", h.devfsAdds())
	}
	h = newHookEnv(t, api.OSFreeBSD, "10.20.0.12", "fd00:20::12")
	h.devfs[4] = nil // the devfs service did not load it: a set nobody loaded hides nothing
	if err := h.create(t, 4); err == nil || h.created() {
		t.Fatalf("a jail on an empty stock ruleset was created: %v", err)
	}
}

// A jail given a device gets its private ruleset in the kernel before jail(8) mounts its /dev: the stock sets it
// includes, then the device paths, in the order the renderer gives them.
func TestCreateLoadsTheDevfsRulesetOfAJailWithDevices(t *testing.T) {
	h := newHookEnv(t, api.OSFreeBSD, "10.20.0.12", "fd00:20::12", "tun", "dri")
	n, rules, err := render.DevfsRuleset([]string{"tun", "dri"})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.create(t, n); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, r := range rules {
		want = append(want, strings.Join(r[1:], " "))
	}
	if got := h.devfsAdds(); !slices.Equal(got, want) {
		t.Fatalf("loaded %q, want %q", got, want)
	}
	if len(h.devfs[n]) != len(rules) {
		t.Fatalf("the kernel has %q for ruleset %d", h.devfs[n], n)
	}
	// the prestart hook comes after jail(8) mounted /dev: it loads nothing
	h.devfsCmds = nil
	if err := h.local.RunHook(context.Background(), PhasePreStart, "alpha_web"); err != nil {
		t.Fatal(err)
	}
	if len(h.devfsCmds) != 0 {
		t.Fatalf("the prestart hook ran %q", h.devfsCmds)
	}
}

// Every Linux jail has a private ruleset, devices or not: hide everything, then the nodes of a Linux userland.
func TestCreateLoadsTheDevfsRulesetOfALinuxJail(t *testing.T) {
	h := newHookEnv(t, api.OSLinux, "10.20.0.12", "fd00:20::12")
	n, rules, _ := render.LinuxDevfsRuleset(nil)
	if err := h.create(t, n); err != nil {
		t.Fatal(err)
	}
	if len(h.devfs[n]) != len(rules) || h.devfs[n][0] != "hide" {
		t.Fatalf("ruleset %d in the kernel: %q", n, h.devfs[n])
	}
	if !slices.Contains(h.devfs[n], "path null unhide") || slices.Contains(h.devfs[n], "path vtbd0 unhide") {
		t.Fatalf("%q", h.devfs[n])
	}
}

// A ruleset number is one the helper loaded for this jail, never one that is merely in a range: a number nobody loaded
// is an empty ruleset, which hides nothing. The jail is not created, and no rule is loaded under the foreign number.
func TestCreateRefusesADevfsRulesetThatIsNotTheJails(t *testing.T) {
	h := newHookEnv(t, api.OSFreeBSD, "10.20.0.12", "fd00:20::12", "tun")
	tun, _, _ := render.DevfsRuleset([]string{"tun"})
	other, _, _ := render.DevfsRuleset([]string{"bpf"})
	for _, n := range []int{31337, 100, other, tun + render.DevfsLinuxOffset, 0, 1} {
		err := h.create(t, n)
		if err == nil || h.created() {
			t.Errorf("devfs_ruleset = %d: created (%v)", n, err)
		}
		if _, loaded := h.devfs[n]; loaded && n > 5 {
			t.Errorf("devfs_ruleset = %d: something loaded %q", n, h.devfs[n])
		}
	}
	if err := h.create(t, tun); err != nil {
		t.Fatalf("the jail's own ruleset: %v", err)
	}
}

// The fstab of a jail mounts devfs (a Linux jail's /dev) with the jail's own ruleset and no other, and never without one:
// a devfs mounted without a ruleset shows the host's whole /dev.
func TestFstabDevfsCarriesTheJailsRuleset(t *testing.T) {
	h := newHookEnv(t, api.OSLinux, "10.20.0.12", "fd00:20::12")
	n, _, _ := render.LinuxDevfsRuleset(nil)
	root := filepath.Join(h.cfg.MountBase, "projects", "alpha", "jails", "web", "root")
	fstab := filepath.Join(h.cfg.ConfDir, "alpha_web.fstab")
	conf := filepath.Join(h.cfg.ConfDir, "alpha_web.conf")
	write := func(line string) error {
		t.Helper()
		mustWrite(t, fstab, line+"\n")
		mustWrite(t, conf, strings.Replace(strings.Replace(h.goodConf(), "devfs_ruleset = 4;", fmt.Sprintf("devfs_ruleset = %d;", n), 1),
			"\tmount.devfs;\n", "\tmount.devfs;\n\tmount.fstab = \""+fstab+"\";\n", 1))
		err := h.local.Jails().Create(context.Background(), conf, "alpha_web")
		_ = h.jails.Remove(context.Background(), conf, "alpha_web")
		return err
	}
	if err := write(fmt.Sprintf("devfs %s/dev devfs rw,ruleset=%d 0 0", root, n)); err != nil {
		t.Fatalf("the jail's own ruleset: %v", err)
	}
	for _, line := range []string{fmt.Sprintf("devfs %s/dev devfs rw,ruleset=31337 0 0", root), fmt.Sprintf("devfs %s/dev devfs rw 0 0", root),
		fmt.Sprintf("devfs %s/dev devfs rw,ruleset=%d,ruleset=31337 0 0", root, n)} {
		if err := write(line); !api.IsCode(err, api.CodeForbidden) {
			t.Errorf("%s: %v (want forbidden)", line, err)
		}
	}
	// and a file that is written is held to the same: no devfs line without a ruleset
	if err := h.local.WriteFile(context.Background(), WriteFileReq{Path: fstab, Data: []byte("devfs " + root + "/mnt devfs rw 0 0\n"), Mode: 0o644}); !api.IsCode(err, api.CodeForbidden) {
		t.Errorf("an fstab with a devfs line without a ruleset was written: %v", err)
	}
}

// Two jails with the same devices share one ruleset, whose number says what it holds. Starting the second keeps the set
// the first one mounts as it is: FreeBSD empties a ruleset a mounted devfs uses on delset and keeps it, and a device
// node made while it is empty would show in the running jail for good.
func TestCreateKeepsADevfsRulesetThatHoldsTheRightRules(t *testing.T) {
	h := newHookEnv(t, api.OSFreeBSD, "10.20.0.12", "fd00:20::12", "tun")
	n, rules, _ := render.DevfsRuleset([]string{"tun"})
	if err := h.create(t, n); err != nil {
		t.Fatal(err)
	}
	h.devfsCmds = nil
	h.devfsEmptiesSets = true // what the kernel does to a set in use
	if err := h.create(t, n); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.devfsCmds {
		if strings.Contains(c, "delset") || strings.Contains(c, " add ") {
			t.Errorf("the ruleset in use was changed: %s", c)
		}
	}
	if len(h.devfs[n]) != len(rules) {
		t.Fatalf("ruleset %d holds %q", n, h.devfs[n])
	}
}

// A jail never starts on a ruleset that was not loaded.
func TestCreateRefusesWhenTheDevfsRulesetCannotBeLoaded(t *testing.T) {
	h := newHookEnv(t, api.OSLinux, "10.20.0.12", "fd00:20::12")
	h.devfsFail = "devfs: Operation not permitted"
	n, _, _ := render.LinuxDevfsRuleset(nil)
	err := h.create(t, n)
	if err == nil || !strings.Contains(err.Error(), "the jail is not started") || h.created() {
		t.Fatalf("err = %v", err)
	}
	if _, left := h.devfs[n]; left {
		t.Fatalf("a half-loaded ruleset %d stayed in the kernel: %q", n, h.devfs[n])
	}
}

// The stock sets the private ruleset includes must be in the kernel; if the devfs service did not load them the
// jail's /dev would not be hidden, so the start is refused.
func TestCreateRefusesWhenAStockDevfsRulesetIsMissing(t *testing.T) {
	h := newHookEnv(t, api.OSFreeBSD, "10.20.0.12", "fd00:20::12", "tun")
	delete(h.devfs, 2)
	n, _, _ := render.DevfsRuleset([]string{"tun"})
	err := h.create(t, n)
	if err == nil || !strings.Contains(err.Error(), fmt.Sprint("stock ruleset ", 2)) {
		t.Fatalf("err = %v", err)
	}
	if len(h.devfsAdds()) != 0 {
		t.Fatalf("rules were loaded anyway: %q", h.devfsAdds())
	}
}

// The poststop hook leaves the rulesets alone: a ruleset is shared by every jail with the same devices, and the
// number of possible rulesets is small, so nothing leaks.
func TestHookPostStopKeepsTheDevfsRuleset(t *testing.T) {
	h := newHookEnv(t, api.OSFreeBSD, "10.20.0.12", "fd00:20::12", "tun")
	n, _, _ := render.DevfsRuleset([]string{"tun"})
	if err := h.create(t, n); err != nil {
		t.Fatal(err)
	}
	h.devfsCmds = nil
	if err := h.local.RunHook(context.Background(), PhasePostStop, "alpha_web"); err != nil {
		t.Fatal(err)
	}
	if len(h.devfsCmds) != 0 {
		t.Fatalf("poststop ran %q", h.devfsCmds)
	}
}

// A ruleset the kernel still has but that holds no rules (a set a mounted devfs kept alive after its rules went) is
// filled again: a jail must never mount an empty ruleset, which hides nothing.
func TestCreateFillsAnEmptyDevfsRulesetThatStillExists(t *testing.T) {
	h := newHookEnv(t, api.OSFreeBSD, "10.20.0.12", "fd00:20::12", "tun")
	n, rules, _ := render.DevfsRuleset([]string{"tun"})
	h.devfs[n] = nil // exists, empty
	h.devfsEmptiesSets = true
	if err := h.create(t, n); err != nil {
		t.Fatal(err)
	}
	if len(h.devfs[n]) != len(rules) {
		t.Fatalf("the empty ruleset %d was left empty: %q", n, h.devfs[n])
	}
}

// A ruleset that exists with other rules than the jail's devices need (one an older version loaded) is replaced when
// the kernel lets it go; one that stays with other rules is not trusted and not changed: the jail is not started.
func TestCreateReplacesOrRefusesADevfsRulesetWithOtherRules(t *testing.T) {
	h := newHookEnv(t, api.OSFreeBSD, "10.20.0.12", "fd00:20::12", "tun")
	n, rules, _ := render.DevfsRuleset([]string{"tun"})
	h.devfs[n] = []string{"include 1", "path kmem unhide"}
	if err := h.create(t, n); err != nil {
		t.Fatal(err)
	}
	if len(h.devfs[n]) != len(rules) || slices.Contains(h.devfs[n], "path kmem unhide") {
		t.Fatalf("ruleset %d holds %q", n, h.devfs[n])
	}
	h = newHookEnv(t, api.OSFreeBSD, "10.20.0.12", "fd00:20::12", "tun")
	h.devfs[n] = []string{"include 1", "path kmem unhide"}
	h.devfsKeepsSets = true
	err := h.create(t, n)
	if err == nil || !strings.Contains(err.Error(), "the jail is not started") || h.created() {
		t.Fatalf("err = %v", err)
	}
	if len(h.devfsAdds()) != 0 {
		t.Fatalf("rules were added to a foreign ruleset: %q", h.devfsAdds())
	}
}

// jail(8) takes the last of two lines that set one parameter, and the helper's readers would see the first: so a
// jail.conf sets every parameter once, whatever the parameter. The renderer writes each one once.
func TestJailConfSetsEveryParameterOnce(t *testing.T) {
	h := newHookEnv(t, api.OSFreeBSD, "10.20.0.12", "fd00:20::12")
	ctx := context.Background()
	fstab := filepath.Join(h.cfg.ConfDir, "alpha_web.fstab")
	tun, _, _ := render.DevfsRuleset([]string{"tun"})
	for name, extra := range map[string]string{
		"devfs_ruleset": fmt.Sprintf("\tdevfs_ruleset = %d;\n", tun),
		"mount.fstab":   "\tmount.fstab = \"" + fstab + "\";\n\tmount.fstab = \"" + fstab + "\";\n",
		"path":          "\tpath = \"" + filepath.Join(h.cfg.MountBase, "projects", "alpha", "jails", "web", "root") + "\";\n",
		"securelevel":   "\tsecurelevel = 1;\n",
	} {
		h := newHookEnv(t, api.OSFreeBSD, "10.20.0.12", "fd00:20::12")
		conf := filepath.Join(h.cfg.ConfDir, "alpha_web.conf")
		mustWrite(t, fstab, "")
		text := strings.Replace(h.goodConf(), "\tmount.devfs;\n", "\tmount.devfs;\n"+extra, 1)
		if err := h.cfg.checkJailConf(WithAdmin(ctx, "a"), "alpha_web", text); err == nil {
			t.Errorf("%s twice: accepted", name)
		}
		// a file written behind the helper's back is held to the same when the jail is made
		mustWrite(t, conf, text)
		if err := h.local.Jails().Create(ctx, conf, "alpha_web"); err == nil || h.created() {
			t.Errorf("%s twice: the jail was created (%v)", name, err)
		}
	}
	conf2, err := render.JailConf(render.JailConfInput{Name: "alpha_web", Hostname: "web", Path: "/x/projects/alpha/jails/web/root", Interfaces: []string{"jo0123456789a0b"},
		FstabPath: fstab, OS: api.OSFreeBSD, Allow: []string{"raw_sockets", "sysvipc"}})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, l := range strings.Split(conf2, "\n") {
		if m := paramRE.FindStringSubmatch(strings.TrimLeft(l, "\t")); m != nil {
			if seen[m[1]] {
				t.Errorf("the renderer writes %s twice", m[1])
			}
			seen[m[1]] = true
		}
	}
}

// A jail whose devices (or whose being a Linux jail) give it a private ruleset is not started on the stock ruleset of
// jails either: the stock one unhides nodes the private one leaves out.
func TestCreateRefusesTheStockRulesetForAJailWithItsOwn(t *testing.T) {
	for _, os := range []api.OS{api.OSFreeBSD, api.OSLinux} {
		devices := []string{"tun"}
		if os == api.OSLinux {
			devices = nil
		}
		h := newHookEnv(t, os, "10.20.0.12", "fd00:20::12", devices...)
		if err := h.create(t, 4); !api.IsCode(err, api.CodeForbidden) || h.created() {
			t.Errorf("%s jail on the stock ruleset: %v (want forbidden)", os, err)
		}
	}
}

// The stock rulesets a private one includes must hold their rules, not merely exist: an empty one hides nothing.
func TestCreateRefusesAnEmptyStockRulesetItIncludes(t *testing.T) {
	h := newHookEnv(t, api.OSFreeBSD, "10.20.0.12", "fd00:20::12", "tun")
	h.devfs[1] = nil
	n, _, _ := render.DevfsRuleset([]string{"tun"})
	if err := h.create(t, n); err == nil || h.created() || len(h.devfsAdds()) != 0 {
		t.Fatalf("an empty stock ruleset 1: %v, loaded %q", err, h.devfsAdds())
	}
}

// Jails with the same devices that start at once load their shared ruleset one after the other: rules loaded twice
// over each other, or a ruleset emptied while the other jail mounts it, would leave a /dev that hides less.
func TestConcurrentStartsLoadASharedRulesetOnce(t *testing.T) {
	h := newHookEnv(t, api.OSFreeBSD, "10.20.0.12", "fd00:20::12", "tun")
	ctx := context.Background()
	rec, err := h.local.loadRecord(ctx, JailName{Project: "alpha", Name: "web"})
	if err != nil {
		t.Fatal(err)
	}
	n, rules, _ := render.DevfsRuleset([]string{"tun"})
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() {
			_, err := h.local.loadDevfs(ctx, rec)
			errs <- err
		}()
	}
	for i := 0; i < 8; i++ {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if len(h.devfs[n]) != len(rules) {
		t.Fatalf("ruleset %d holds %q", n, h.devfs[n])
	}
}
