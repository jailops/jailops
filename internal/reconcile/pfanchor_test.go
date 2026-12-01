package reconcile_test

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"jailops.net/jailops/internal/reconcile"
	"jailops.net/jailops/internal/render"
	"jailops.net/jailops/internal/sys/ifconfig"
	"jailops.net/jailops/internal/sys/jailos"
	"jailops.net/jailops/internal/sys/pfctl"
	"jailops.net/jailops/internal/sys/run"
	"jailops.net/jailops/sdk/api"
)

// recordingPF logs loads in order and can swallow the rules of an anchor, as
// a pfctl that accepted a load which did not take effect would.
type recordingPF struct {
	pfctl.Client
	loads []string
	drop  string
}

func (r *recordingPF) Load(ctx context.Context, anchor, rs string) error {
	r.loads = append(r.loads, anchor)
	if anchor == r.drop {
		return nil // accepted, but nothing is there
	}
	return r.Client.Load(ctx, anchor, rs)
}

func TestProjectAnchorIsLoadedBeforeTheJailAnchorAndVerified(t *testing.T) {
	w := newWorld(t, reconcile.Config{})
	pf := &recordingPF{Client: w.PF}
	w.R = reconcile.New(reconcile.Config{}, reconcile.Env{Source: w, Sink: w, Actions: w, Net: w.Net, PF: pf, Jails: w.Jails, Run: privateRunner(), Sysctl: sysctl, Clock: w.clock})
	j := jailDesired("web_nginx")
	j.Project = "web"
	j.AnchorName = render.JailAnchor("web_nginx")
	j.ParentAnchors = map[string]string{render.ProjectAnchor("web"): render.ProjectAnchorRules()}
	w.des = reconcile.Desired{Networks: []reconcile.NetworkDesired{lan()}, Jails: []reconcile.JailDesired{j}}
	w.R.Pass(bg)
	_ = w.Jails.Create(bg, "/etc/jailops/jails/web_nginx/jail.conf", "web_nginx")
	h := j.Epairs[0]
	_, _, _ = w.Net.EpairCreate(bg, h[:len(h)-1])
	_ = w.Net.SetDescription(bg, h, "jailops:"+jailID)
	rep := w.R.Pass(bg)
	if len(rep.Drift["web_nginx"]) != 0 {
		t.Fatalf("%+v", rep.Drift)
	}
	if strings.Join(pf.loads, ",") != "jailops/web,jailops/web/nginx" {
		t.Fatalf("load order: %v", pf.loads)
	}
	// Rules that were accepted but are not there afterwards are drift, not success.
	_ = w.PF.Flush(bg, "jailops/web/nginx")
	pf.loads, pf.drop = nil, "jailops/web/nginx"
	rep = w.R.Pass(bg)
	d := strings.Join(rep.Drift["web_nginx"], ";")
	if !strings.Contains(d, "jailops/web/nginx") || !strings.Contains(d, "after loading") {
		t.Fatalf("a load that did not take effect was reported as success: %v", rep.Drift)
	}
}

func TestStatesOfRemovedRulesAreEnded(t *testing.T) {
	w := newWorld(t, reconcile.Config{})
	pf, r := w.PF, w.R
	v1 := "pass quick on e inet proto tcp to 10.0.0.2 port 80 label \"jo-aaaaaaaaaaaa\"\npass quick on e inet proto tcp to 10.0.0.2 port 22 label \"jo-bbbbbbbbbbbb\"\n"
	v2 := "pass quick on e inet proto tcp to 10.0.0.2 port 80 label \"jo-aaaaaaaaaaaa\"\n"
	if err := r.LoadAnchorForTest(bg, "jailops/p/j", v1); err != nil {
		t.Fatal(err)
	}
	if len(pf.Killed) != 0 {
		t.Fatalf("first load killed %v", pf.Killed)
	}
	if err := r.LoadAnchorForTest(bg, "jailops/p/j", v2); err != nil {
		t.Fatal(err)
	}
	if len(pf.Killed) != 1 || pf.Killed[0] != "jo-bbbbbbbbbbbb" {
		t.Fatalf("killed %v, want only the removed rule's label", pf.Killed)
	}
	// an unchanged ruleset ends nothing
	if err := r.LoadAnchorForTest(bg, "jailops/p/j", v2); err != nil || len(pf.Killed) != 1 {
		t.Fatalf("%v %v", err, pf.Killed)
	}
}

// A rule inserted above unchanged ones gives them new labels (the renderer hashes what is above a rule into its
// label), and the flows of the old labels end; nothing else is touched.
func TestAnInsertedDenyEndsTheFlowsBelowIt(t *testing.T) {
	w := newWorld(t, reconcile.Config{})
	v1 := "pass out quick on e all label \"jo-aaaaaaaaaaaa\"\npass in quick on e all label \"jo-bbbbbbbbbbbb\"\n"
	v2 := "pass out quick on e all label \"jo-aaaaaaaaaaaa\"\nblock drop out quick on e to 10.0.0.0/8\npass in quick on e all label \"jo-cccccccccccc\"\n"
	if err := w.R.LoadAnchorForTest(bg, "jailops/p/j", v1); err != nil {
		t.Fatal(err)
	}
	if err := w.R.LoadAnchorForTest(bg, "jailops/p/j", v2); err != nil {
		t.Fatal(err)
	}
	if len(w.PF.Killed) != 1 || w.PF.Killed[0] != "jo-bbbbbbbbbbbb" {
		t.Fatalf("killed %v", w.PF.Killed)
	}
}

// When the loaded rules cannot be read, nothing is replaced: the flows of a removed rule would never be ended, as the
// next pass would find nothing to compare with.
func TestAnAnchorThatCannotBeReadIsNotReplaced(t *testing.T) {
	w := newWorld(t, reconcile.Config{})
	v1 := "pass quick on e all label \"jo-aaaaaaaaaaaa\"\n"
	if err := w.R.LoadAnchorForTest(bg, "jailops/p/j", v1); err != nil {
		t.Fatal(err)
	}
	w.PF.ReadErr = errors.New("pfctl: the helper did not answer")
	loads := w.PF.LoadCalls["jailops/p/j"]
	err := w.R.LoadAnchorForTest(bg, "jailops/p/j", "pass quick on e inet all label \"jo-dddddddddddd\"\n")
	if err == nil || !strings.Contains(err.Error(), "before replacing") {
		t.Fatalf("%v", err)
	}
	if w.PF.LoadCalls["jailops/p/j"] != loads {
		t.Fatal("the anchor was replaced although its old content is unknown")
	}
	// an anchor that does not exist yet is not an error
	w.PF.ReadErr = api.Errorf(api.CodeNotFound, "pfctl read: Anchor does not exist.")
	if err := w.R.LoadAnchorForTest(bg, "jailops/p/new", v1); err != nil {
		t.Fatalf("%v", err)
	}
}

// failingKill is a pf whose KillLabel refuses while fail is set.
type failingKill struct {
	pfctl.Client
	fail bool
	left []string
}

func (f *failingKill) KillLabel(ctx context.Context, l string) error {
	if f.fail {
		return errors.New("pfctl: busy")
	}
	f.left = append(f.left, l)
	return f.Client.KillLabel(ctx, l)
}

func firewallCond(w *world, jail string) api.Condition {
	for _, c := range w.jailSt[jail] {
		if c.Type == reconcile.CondFirewallApplied {
			return c
		}
	}
	return api.Condition{}
}

// A label whose states pf refused to end is kept: the rule is gone from the anchor, so no later pass would find it.
// FirewallApplied says so until the states are ended, and the next pass ends them.
func TestStatesThatCouldNotBeEndedAreEndedAtALaterPass(t *testing.T) {
	w := newWorld(t, reconcile.Config{})
	fk := &failingKill{Client: w.PF}
	w.R = reconcile.New(reconcile.Config{}, reconcile.Env{Source: w, Sink: w, Actions: w, Net: w.Net, PF: fk, Jails: w.Jails, Run: privateRunner(), Sysctl: sysctl, Clock: w.clock})
	v1 := "pass quick on e inet proto tcp to 10.20.0.10 port 80 label \"jo-aaaaaaaaaaaa\"\npass quick on e inet proto tcp to 10.20.0.10 port 22 label \"jo-bbbbbbbbbbbb\"\n"
	v2 := "pass quick on e inet proto tcp to 10.20.0.10 port 80 label \"jo-aaaaaaaaaaaa\"\n"
	j := jailDesired("web")
	j.Ruleset = v1
	w.des = reconcile.Desired{Networks: []reconcile.NetworkDesired{lan()}, Jails: []reconcile.JailDesired{j}}
	w.R.Pass(bg)
	_ = w.Jails.Create(bg, "/etc/jailops/jails/web/jail.conf", "web")
	h := j.Epairs[0]
	_, _, _ = w.Net.EpairCreate(bg, h[:len(h)-1])
	_ = w.Net.SetDescription(bg, h, "jailops jail=p/web net=lan (host side)")
	w.R.Pass(bg)
	if c := firewallCond(w, "web"); c.Status != api.ConditionTrue || c.Reason != "Applied" {
		t.Fatalf("%+v", c)
	}
	fk.fail = true
	j.Ruleset = v2
	w.des = reconcile.Desired{Networks: []reconcile.NetworkDesired{lan()}, Jails: []reconcile.JailDesired{j}}
	w.R.Pass(bg)
	c := firewallCond(w, "web")
	if c.Status != api.ConditionFalse || c.Reason != "StatesPending" || !strings.Contains(c.Message, "1 removed rule") {
		t.Fatalf("a refused kill is not shown: %+v", c)
	}
	w.R.Pass(bg) // still refused: still pending, and the same reason keeps its time
	if c2 := firewallCond(w, "web"); c2.Reason != "StatesPending" || !c2.Since.Equal(c.Since) {
		t.Fatalf("%+v", c2)
	}
	fk.fail = false
	w.R.Pass(bg)
	if len(fk.left) != 1 || fk.left[0] != "jo-bbbbbbbbbbbb" {
		t.Fatalf("the label was not retried: %v", fk.left)
	}
	if c := firewallCond(w, "web"); c.Status != api.ConditionTrue || c.Reason != "Applied" {
		t.Fatalf("%+v", c)
	}
	fk.left = nil
	w.R.Pass(bg)
	if len(fk.left) != 0 {
		t.Fatalf("an ended label was tried again: %v", fk.left)
	}
}

// pf disabled, or a main ruleset without the anchor line, leaves the anchors loaded and applied by nothing: the
// condition says so as soon as a pass looks, and says Applied again when pf is right.
func TestFirewallAppliedFollowsPF(t *testing.T) {
	w := newWorld(t, reconcile.Config{})
	var info, rules string
	f := run.NewFake()
	f.Add(run.Rule{Name: "ifconfig", Args: []string{run.RestArgs}})
	f.Add(run.Rule{Name: "pfctl", Args: []string{"-s", "info"}, Fn: func(run.Cmd) (run.Result, error) { return run.Result{Stdout: []byte(info)}, nil }})
	f.Add(run.Rule{Name: "pfctl", Args: []string{"-s", "rules"}, Fn: func(run.Cmd) (run.Result, error) { return run.Result{Stdout: []byte(rules)}, nil }})
	w.R = reconcile.New(reconcile.Config{}, reconcile.Env{Source: w, Sink: w, Actions: w, Net: w.Net, PF: w.PF, Jails: w.Jails, Run: f, Sysctl: sysctl, Clock: w.clock})
	j := jailDesired("web")
	w.des = reconcile.Desired{Networks: []reconcile.NetworkDesired{lan()}, Jails: []reconcile.JailDesired{j}}
	w.R.Pass(bg)
	_ = w.Jails.Create(bg, "/etc/jailops/jails/web/jail.conf", "web")
	h := j.Epairs[0]
	_, _, _ = w.Net.EpairCreate(bg, h[:len(h)-1])
	_ = w.Net.SetDescription(bg, h, "jailops jail=p/web net=lan (host side)")
	for _, c := range []struct{ info, rules, reason, has string }{
		{"Status: Enabled\n", "anchor \"jailops/*\" all\n", "Applied", "are loaded"},
		{"Status: Disabled\n", "anchor \"jailops/*\" all\n", "PFNotApplying", "pf is disabled"},
		{"Status: Enabled\n", "block all\n", "PFNotApplying", `no line anchor "jailops/*"`},
		{"Status: Enabled\n", "anchor \"jailops/*\" all\n", "Applied", "are loaded"},
	} {
		info, rules = c.info, c.rules
		w.R.Pass(bg)
		got := firewallCond(w, "web")
		if got.Reason != c.reason || !strings.Contains(got.Message, c.has) || (c.reason == "Applied") != (got.Status == api.ConditionTrue) {
			t.Fatalf("%q %q: %+v", c.info, c.rules, got)
		}
	}
}

// An address set that lost its last member is rendered with its braces, so that pf empties the table; the loop
// compares the members of every table with the kernel's, the empty one included.
func TestAnEmptiedAddressSetIsEmptiedInTheKernel(t *testing.T) {
	w := newWorld(t, reconcile.Config{})
	j := jailDesired("web")
	j.Ruleset = "table <s_office> persist { }\nblock in quick from <s_office> to any\n"
	w.des = reconcile.Desired{Networks: []reconcile.NetworkDesired{lan()}, Jails: []reconcile.JailDesired{j}}
	w.R.Pass(bg)
	_ = w.Jails.Create(bg, "/etc/jailops/jails/web/jail.conf", "web")
	h := j.Epairs[0]
	_, _, _ = w.Net.EpairCreate(bg, h[:len(h)-1])
	_ = w.Net.SetDescription(bg, h, "jailops jail=p/web net=lan (host side)")
	// a member the kernel still holds, left by an earlier load
	if err := w.PF.TableAdd(bg, "jailops/web", "s_office", "198.51.100.7"); err != nil {
		t.Fatal(err)
	}
	rep := w.R.Pass(bg)
	if len(w.PF.Killed) != 0 || strings.Contains(strings.Join(rep.Drift["web"], ";"), "is missing") {
		t.Fatalf("%+v", rep.Drift)
	}
	if m, _ := w.PF.TableShow(bg, "jailops/web", "s_office"); len(m) != 0 {
		t.Fatalf("the table still holds %v", m)
	}
}

// failingLoad refuses the next load, as a pfctl that could not take the rules would.
type failingLoad struct {
	pfctl.Client
	fail bool
}

func (f *failingLoad) Load(ctx context.Context, anchor, rs string) error {
	if f.fail {
		return errors.New("pfctl: busy")
	}
	return f.Client.Load(ctx, anchor, rs)
}

// webWithRuleset starts a running jail "web" whose anchor holds rules v1 (three labelled rules).
const (
	rulesAB = "pass quick on e inet proto tcp to 10.20.0.10 port 80 label \"jo-aaaaaaaaaaaa\"\npass quick on e inet proto tcp to 10.20.0.10 port 22 label \"jo-bbbbbbbbbbbb\"\n"
	rulesA  = "pass quick on e inet proto tcp to 10.20.0.10 port 80 label \"jo-aaaaaaaaaaaa\"\n"
)

func pendingWorld(t *testing.T, file string, pf pfctl.Client, w *world) {
	t.Helper()
	cfg := reconcile.Config{PendingKillsFile: file}
	w.R = reconcile.New(cfg, reconcile.Env{Source: w, Sink: w, Actions: w, Net: w.Net, PF: pf, Jails: w.Jails, Run: privateRunner(), Sysctl: sysctl, Clock: w.clock})
}

func startWeb(w *world, rules string) reconcile.JailDesired {
	j := jailDesired("web")
	j.Ruleset = rules
	w.des = reconcile.Desired{Networks: []reconcile.NetworkDesired{lan()}, Jails: []reconcile.JailDesired{j}}
	w.R.Pass(bg)
	_ = w.Jails.Create(bg, "/etc/jailops/jails/web/jail.conf", "web")
	h := j.Epairs[0]
	_, _, _ = w.Net.EpairCreate(bg, h[:len(h)-1])
	_ = w.Net.SetDescription(bg, h, "jailops jail=p/web net=lan (host side)")
	w.R.Pass(bg)
	return j
}

// A daemon that stops after an anchor was loaded and before the states of the removed rules were ended finds the labels
// again at its next start: the loaded anchor no longer names them, so only the file can.
func TestPendingStatesSurviveARestartOfTheDaemon(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pending-pf-kills.json")
	w := newWorld(t, reconcile.Config{})
	fk := &failingKill{Client: w.PF}
	pendingWorld(t, file, fk, w)
	j := startWeb(w, rulesAB)
	fk.fail = true // the kill never happens: the daemon stops right after the load
	j.Ruleset = rulesA
	w.des = reconcile.Desired{Networks: []reconcile.NetworkDesired{lan()}, Jails: []reconcile.JailDesired{j}}
	w.R.Pass(bg)
	if c := firewallCond(w, "web"); c.Reason != "StatesPending" {
		t.Fatalf("%+v", c)
	}
	b, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(b), "jo-bbbbbbbbbbbb") {
		t.Fatalf("the label was not written down: %q %v", b, err)
	}
	// the daemon starts again: a new loop, the same file, the same kernel
	fk2 := &failingKill{Client: w.PF}
	pendingWorld(t, file, fk2, w)
	w.R.Pass(bg)
	if len(fk2.left) != 1 || fk2.left[0] != "jo-bbbbbbbbbbbb" {
		t.Fatalf("the label was not ended after the restart: %v", fk2.left)
	}
	if c := firewallCond(w, "web"); c.Status != api.ConditionTrue || c.Reason != "Applied" {
		t.Fatalf("%+v", c)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the file stays after the states were ended: %v", err)
	}
}

// The labels are written down before the new rules are loaded. A load that does not happen leaves the rules, so their
// labels are forgotten and nothing is ended.
func TestALoadThatFailsEndsNothingAndLeavesNoPendingLabel(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pending-pf-kills.json")
	w := newWorld(t, reconcile.Config{})
	fk := &failingKill{Client: w.PF}
	fl := &failingLoad{Client: fk}
	pendingWorld(t, file, fl, w)
	j := startWeb(w, rulesAB)
	fl.fail = true
	j.Ruleset = rulesA
	w.des = reconcile.Desired{Networks: []reconcile.NetworkDesired{lan()}, Jails: []reconcile.JailDesired{j}}
	w.R.Pass(bg)
	if len(fk.left) != 0 {
		t.Fatalf("a state was ended for a rule that is still loaded: %v", fk.left)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a label of a rule that is still loaded was kept: %v", err)
	}
}

// A file of an earlier run that names a rule that is loaded again ends nothing; a file this version cannot read is
// ignored with a log line and never blocks the pass.
func TestPendingFileThatIsStaleOrUnreadableIsHarmless(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "pending-pf-kills.json")
	w := newWorld(t, reconcile.Config{})
	fk := &failingKill{Client: w.PF}
	pendingWorld(t, file, fk, w)
	j := startWeb(w, rulesAB)
	_ = j
	// the label of a rule that is loaded now
	if err := os.WriteFile(file, []byte(`{"version":1,"anchors":{"jailops/web":["jo-aaaaaaaaaaaa"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	fk2 := &failingKill{Client: w.PF}
	pendingWorld(t, file, fk2, w)
	w.R.Pass(bg)
	if len(fk2.left) != 0 {
		t.Fatalf("the connections of a rule that is loaded were ended: %v", fk2.left)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the stale label stays: %v", err)
	}
	for _, body := range []string{"not json", `{"version":99,"anchors":{"jailops/web":["jo-bbbbbbbbbbbb"]}}`} {
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		fk3 := &failingKill{Client: w.PF}
		pendingWorld(t, file, fk3, w)
		w.R.Pass(bg)
		if len(fk3.left) != 0 {
			t.Fatalf("%q: a file of another form ended states: %v", body, fk3.left)
		}
		if c := firewallCond(w, "web"); c.Status != api.ConditionTrue {
			t.Fatalf("%q: %+v", body, c)
		}
	}
}

// What the loop could not ask pf is not an answer: the anchor holds the rendered rules, whether pf evaluates them is not
// known, and the condition is Unknown (reason Unverified), never True.
func TestFirewallAppliedIsUnknownWhenPFCannotBeAsked(t *testing.T) {
	w := newWorld(t, reconcile.Config{})
	var infoErr, rulesErr error
	info, rules := "Status: Enabled\n", "anchor \"jailops/*\" all\n"
	f := run.NewFake()
	f.Add(run.Rule{Name: "ifconfig", Args: []string{run.RestArgs}})
	f.Add(run.Rule{Name: "pfctl", Args: []string{"-s", "info"}, Fn: func(run.Cmd) (run.Result, error) { return run.Result{Stdout: []byte(info)}, infoErr }})
	f.Add(run.Rule{Name: "pfctl", Args: []string{"-s", "rules"}, Fn: func(run.Cmd) (run.Result, error) { return run.Result{Stdout: []byte(rules)}, rulesErr }})
	w.R = reconcile.New(reconcile.Config{}, reconcile.Env{Source: w, Sink: w, Actions: w, Net: w.Net, PF: w.PF, Jails: w.Jails, Run: f, Sysctl: sysctl, Clock: w.clock})
	startWeb(w, "")
	j := jailDesired("web")
	j.Ruleset = rulesA
	w.des = reconcile.Desired{Networks: []reconcile.NetworkDesired{lan()}, Jails: []reconcile.JailDesired{j}}
	for _, c := range []struct {
		name            string
		info, rules     string
		infoErr, rulErr error
		reason          string
		status          string
	}{
		{"healthy", "Status: Enabled\n", "anchor \"jailops/*\" all\n", nil, nil, "Applied", api.ConditionTrue},
		{"pfctl info fails", "", "", errors.New("exit 1"), nil, "Unverified", api.ConditionUnknown},
		{"no Status line", "State Table Total\n", "", nil, nil, "Unverified", api.ConditionUnknown},
		{"ruleset cannot be read", "Status: Enabled\n", "", nil, errors.New("exit 1"), "PFNotApplying", api.ConditionFalse},
		{"disabled", "Status: Disabled\n", "", nil, nil, "PFNotApplying", api.ConditionFalse},
		{"healthy again", "Status: Enabled\n", "anchor \"jailops/*\" all\n", nil, nil, "Applied", api.ConditionTrue},
	} {
		info, rules, infoErr, rulesErr = c.info, c.rules, c.infoErr, c.rulErr
		w.R.Pass(bg)
		got := firewallCond(w, "web")
		if got.Reason != c.reason || got.Status != c.status {
			t.Fatalf("%s: %+v", c.name, got)
		}
	}
}

// lockedLog is a log the test reads while the reconciler writes it.
type lockedLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedLog) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// The rules of a running jail that did not go into pf at one pass go in at the next one, whether an operation held the
// jail or pf refused the load, and FirewallApplied says why meanwhile. Rules that stay out for a minute are named in the
// log with the reason, once, and the log says when they are in again.
func TestRulesThatWereNotLoadedAreLoadedAtTheNextPass(t *testing.T) {
	w := newWorld(t, reconcile.Config{})
	fl := &failingLoad{Client: w.PF}
	log := &lockedLog{}
	w.R = reconcile.New(reconcile.Config{}, reconcile.Env{Source: w, Sink: w, Actions: w, Net: w.Net, PF: fl, Jails: w.Jails, Run: privateRunner(),
		Sysctl: sysctl, Clock: w.clock, Log: slog.New(slog.NewTextHandler(log, nil))})
	j := startWeb(w, rulesAB)
	if c := firewallCond(w, "web"); c.Status != api.ConditionTrue {
		t.Fatalf("%+v", c)
	}
	applied := func(rules string) {
		t.Helper()
		if live, _ := w.PF.Read(bg, j.AnchorName); live != rules {
			t.Fatalf("pf holds %q, want %q", live, rules)
		}
		if c := firewallCond(w, "web"); c.Status != api.ConditionTrue || !strings.HasPrefix(c.Message, "rules "+render.RulesID(rules)+" ") {
			t.Fatalf("%+v", c)
		}
	}
	notLoaded := func(why string) {
		t.Helper()
		if c := firewallCond(w, "web"); c.Status != api.ConditionFalse || c.Reason != "NotLoaded" || !strings.Contains(c.Message, why) {
			t.Fatalf("%+v", c)
		}
	}

	// an operation holds the jail: its rules stay as they are, and the next pass loads the new ones
	j.Ruleset = rulesA
	w.des.Jails = []reconcile.JailDesired{j}
	unlock, err := w.TryLock("an operation", "anchor/web")
	if err != nil {
		t.Fatal(err)
	}
	w.R.Pass(bg)
	notLoaded("busy")
	unlock()
	w.R.Pass(bg)
	applied(rulesA)

	// pf refuses the load for minutes: the condition and, after a minute, the log say so; the first pass after loads
	j.Ruleset = rulesAB
	w.des.Jails = []reconcile.JailDesired{j}
	fl.fail = true
	w.R.Pass(bg)
	notLoaded("pfctl: busy")
	if strings.Contains(log.String(), "not in pf") {
		t.Fatalf("a load that failed once was logged: %s", log)
	}
	for range 3 {
		w.clock.Advance(time.Minute)
		w.R.Pass(bg)
	}
	notLoaded("pfctl: busy")
	if n := strings.Count(log.String(), "the firewall rules of a jail are not in pf"); n != 1 || !strings.Contains(log.String(), "pfctl: busy") {
		t.Fatalf("want one line with the reason, got %d: %s", n, log)
	}
	fl.fail = false
	w.R.Pass(bg)
	applied(rulesAB)
	if !strings.Contains(log.String(), "the firewall rules of a jail are in pf again") {
		t.Fatalf("the recovery is not in the log: %s", log)
	}
}

// firstRead gives at the first read of a pass the jails of old, as they were before a change, and des as it is stored at
// every later read.
type firstRead struct {
	w     *world
	old   []reconcile.JailDesired
	reads int
}

func (f *firstRead) Desired(ctx context.Context) (reconcile.Desired, error) {
	d, err := f.w.Desired(ctx)
	f.reads++
	if f.reads == 1 {
		d.Jails = f.old
	}
	return d, err
}

// A start loaded the newer rules of a jail after the pass read the desired state: the loop does not put the old ones
// back, and does not end the connections of the rules that are new.
func TestTheRulesOfAJailStartedDuringThePassAreNotReplacedByOldOnes(t *testing.T) {
	w := newWorld(t, reconcile.Config{})
	j := startWeb(w, rulesA) // the start's own load: rulesA is what the jail has now
	old := j
	old.Ruleset = rulesAB
	w.R = reconcile.New(reconcile.Config{}, reconcile.Env{Source: &firstRead{w: w, old: []reconcile.JailDesired{old}}, Sink: w, Actions: w, Net: w.Net, PF: w.PF,
		Jails: w.Jails, Run: privateRunner(), Sysctl: sysctl, Clock: w.clock})
	killed := len(w.PF.Killed)
	w.R.Pass(bg)
	if live, _ := w.PF.Read(bg, j.AnchorName); live != rulesA {
		t.Fatalf("the old rules were loaded over the new ones: %q", live)
	}
	if len(w.PF.Killed) != killed {
		t.Fatalf("connections of the new rules were ended: %v", w.PF.Killed[killed:])
	}
	if c := firewallCond(w, "web"); c.Status != api.ConditionTrue || !strings.HasPrefix(c.Message, "rules "+render.RulesID(rulesA)+" ") {
		t.Fatalf("%+v", c)
	}
}

// A jail restarted with another address after the pass read the desired state does not get the old gateway route on its
// new link.
func TestTheLinkOfAJailRestartedDuringThePassGetsNoOldStep(t *testing.T) {
	w := newWorld(t, reconcile.Config{})
	j := startWeb(w, rulesA)
	host := j.Epairs[0]
	steps, _ := render.AttachPlan(render.AttachInput{JailID: jailID, JailUUID: jailID, Index: 0,
		IPv4: netip.MustParsePrefix("10.20.0.11/32"), Gateway4: netip.MustParseAddr("10.20.0.1")})
	var hostSteps []render.Step
	for _, s := range steps {
		if s.Phase == render.PhaseHost {
			hostSteps = append(hostSteps, s)
		}
	}
	now := j
	now.Attach = [][]render.Step{hostSteps}
	w.des.Jails = []reconcile.JailDesired{now}
	_ = w.Net.RouteDelete(bg, ifconfig.Route{Dest: "10.20.0.10/32", Interface: host}) // the restart: the old route is gone
	w.R = reconcile.New(reconcile.Config{}, reconcile.Env{Source: &firstRead{w: w, old: []reconcile.JailDesired{j}}, Sink: w, Actions: w, Net: w.Net, PF: w.PF,
		Jails: w.Jails, Run: privateRunner(), Sysctl: sysctl, Clock: w.clock, Routes: routeTable(w.Net)})
	w.R.Pass(bg)
	for _, r := range w.Net.Routes() {
		if strings.Contains(r, "10.20.0.10/32") {
			t.Fatalf("the old route came back on the new link: %q", w.Net.Routes())
		}
	}
}

// ghostJails lists a jail the kernel ran when the pass looked at it and that a stop ended since: Get, which the loop
// asks under the jail's lock, says it is not running.
type ghostJails struct {
	jailos.Jails
	ghost string
}

func (g ghostJails) List(ctx context.Context) ([]jailos.Jail, error) {
	js, err := g.Jails.List(ctx)
	return append(js, jailos.Jail{JID: 99, Name: g.ghost}), err
}

func readyCond(w *world, jail string) api.Condition {
	for _, c := range w.jailSt[jail] {
		if c.Type == reconcile.CondReady {
			return c
		}
	}
	return api.Condition{}
}

// A jail stopped after the pass looked at the kernel (the stop emptied its anchor and took its link down) gets neither
// its rules nor a step of its link back: under the lock the loop asks the kernel whether the jail runs.
func TestAJailStoppedDuringThePassGetsNoRulesAndNoLink(t *testing.T) {
	for _, link := range []bool{false, true} {
		w := newWorld(t, reconcile.Config{})
		j := startWeb(w, rulesA)
		if link { // a route of the link is missing: the link part of the pass acts first
			_ = w.Net.RouteDelete(bg, ifconfig.Route{Dest: "10.20.0.10/32", Interface: j.Epairs[0]})
		}
		_ = w.PF.Flush(bg, j.AnchorName) // the stop
		_ = w.Jails.Remove(bg, "/etc/jailops/jails/web/jail.conf", "web")
		w.R = reconcile.New(reconcile.Config{}, reconcile.Env{Source: w, Sink: w, Actions: w, Net: w.Net, PF: w.PF, Jails: ghostJails{Jails: w.Jails, ghost: "web"},
			Run: privateRunner(), Sysctl: sysctl, Clock: w.clock, Routes: routeTable(w.Net)})
		w.R.Pass(bg)
		if live, _ := w.PF.Read(bg, j.AnchorName); len(pfctl.RuleLines(live)) != 0 {
			t.Fatalf("link %v: the rules of a stopped jail were loaded: %q", link, live)
		}
		if link && slices.ContainsFunc(w.Net.Routes(), func(r string) bool { return strings.Contains(r, "10.20.0.10/32") }) {
			t.Fatalf("a route was added to the link of a stopped jail: %q", w.Net.Routes())
		}
		if c := readyCond(w, "web"); c.Reason != api.ConditionStopped {
			t.Fatalf("link %v: %+v", link, c)
		}
	}
}

// A jail deleted, or whose firewall was removed, after the pass read the desired state has nothing to load: the pass
// loads nothing and reports no firewall for it, not rules that are loaded at the next pass.
func TestAJailThatLostItsFirewallDuringThePassReportsNone(t *testing.T) {
	for _, deleted := range []bool{false, true} {
		w := newWorld(t, reconcile.Config{})
		j := startWeb(w, rulesA)
		old := j
		old.Ruleset = rulesAB
		now := j
		now.Ruleset, now.Anchor = "", nil
		w.des.Jails = []reconcile.JailDesired{now}
		if deleted {
			w.des.Jails = nil
		}
		w.R = reconcile.New(reconcile.Config{}, reconcile.Env{Source: &firstRead{w: w, old: []reconcile.JailDesired{old}}, Sink: w, Actions: w, Net: w.Net, PF: w.PF,
			Jails: w.Jails, Run: privateRunner(), Sysctl: sysctl, Clock: w.clock})
		w.R.Pass(bg)
		if live, _ := w.PF.Read(bg, j.AnchorName); live != rulesA {
			t.Fatalf("deleted %v: rules were loaded: %q", deleted, live)
		}
		if c := firewallCond(w, "web"); c.Type != "" {
			t.Fatalf("deleted %v: a firewall is reported: %+v", deleted, c)
		}
	}
}
