package reconcile_test

import (
	"context"
	"strings"
	"testing"

	"jailops.net/jailops/internal/reconcile"
	"jailops.net/jailops/internal/sys/run"
)

func TestHostPassLoadsModulesBeforeSysctlsAndGivesBack(t *testing.T) {
	w := newWorld(t, reconcile.Config{})
	loaded := map[string]bool{}
	vals := map[string]string{"net.link.epair.q1": "0", "net.link.epair.q2": "1", "net.link.epair.q3": "1", "kern.elf64.fallback_brand": "-1"}
	var log []string
	f := run.NewFake()
	f.Add(run.Rule{Name: "kldstat", Args: []string{run.RestArgs}, Fn: func(c run.Cmd) (run.Result, error) {
		if loaded[c.Args[2]] {
			return run.Result{}, nil
		}
		return run.Result{}, &run.ExitError{Code: 1}
	}})
	f.Add(run.Rule{Name: "kldload", Args: []string{run.RestArgs}, Fn: func(c run.Cmd) (run.Result, error) {
		loaded[c.Args[0]] = true
		log = append(log, "kldload "+c.Args[0])
		return run.Result{}, nil
	}})
	f.Add(run.Rule{Name: "sysctl", Args: []string{run.RestArgs}, Fn: func(c run.Cmd) (run.Result, error) {
		k, v, _ := strings.Cut(c.Args[0], "=")
		if !loaded["if_epair"] && strings.HasPrefix(k, "net.link.epair") {
			return run.Result{}, &run.ExitError{Code: 1, Stderr: "unknown oid"}
		}
		vals[k] = v
		log = append(log, "sysctl "+c.Args[0])
		return run.Result{}, nil
	}})
	want := reconcile.HostDesired{
		Modules: []string{"if_epair", "pf", "linux64"},
		Sysctls: map[string]string{"net.link.epair.q1": "1", "net.link.epair.q2": "0", "net.link.epair.q3": "0", "kern.elf64.fallback_brand": "3"},
		Release: map[string]string{"kern.elf64.fallback_brand": "-1"},
	}
	rd := func(_ context.Context, n string) (string, error) { return vals[n], nil }
	r := reconcile.New(reconcile.Config{}, reconcile.Env{Source: w, Sink: w, Actions: w, Net: w.Net, PF: w.PF, Jails: w.Jails, Run: f, Sysctl: rd, Clock: w.clock})
	w.des = reconcile.Desired{Host: want}
	rep := r.Pass(bg)
	if len(rep.Failures) != 0 {
		t.Fatalf("%v", rep.Failures)
	}
	got := strings.Join(log, "; ")
	wantLog := "kldload if_epair; kldload pf; kldload linux64; sysctl kern.elf64.fallback_brand=3; sysctl net.link.epair.q1=1; sysctl net.link.epair.q2=0; sysctl net.link.epair.q3=0"
	if got != wantLog {
		t.Fatalf("%s", got)
	}
	// Converged: a second pass does nothing.
	log = nil
	r.Pass(bg)
	if len(log) != 0 {
		t.Fatalf("%v", log)
	}
	// Drift is corrected again.
	vals["net.link.epair.q2"] = "1"
	r.Pass(bg)
	if strings.Join(log, ";") != "sysctl net.link.epair.q2=0" {
		t.Fatalf("%v", log)
	}
	// The last Linux jail is gone: the brand returns to -1, the others stay.
	log = nil
	delete(want.Sysctls, "kern.elf64.fallback_brand")
	w.des = reconcile.Desired{Host: want}
	r.Pass(bg)
	if strings.Join(log, ";") != "sysctl kern.elf64.fallback_brand=-1" || vals["kern.elf64.fallback_brand"] != "-1" {
		t.Fatalf("%v %v", log, vals)
	}
	// A value the helper refuses is a failure, not a crash.
	f2 := run.NewFake()
	f2.Add(run.Rule{Name: "kldstat", Args: []string{run.RestArgs}})
	f2.Add(run.Rule{Name: "sysctl", Args: []string{run.RestArgs}, Fn: func(run.Cmd) (run.Result, error) {
		return run.Result{}, &run.ExitError{Code: 1, Stderr: "forbidden"}
	}})
	vals["net.link.epair.q2"] = "1"
	r2 := reconcile.New(reconcile.Config{}, reconcile.Env{Source: w, Sink: w, Actions: w, Net: w.Net, PF: w.PF, Jails: w.Jails, Run: f2, Sysctl: rd, Clock: w.clock})
	rep = r2.Pass(bg)
	if !strings.Contains(rep.Failures["host/sysctl/net.link.epair.q2"], "forbidden") {
		t.Fatalf("%v", rep.Failures)
	}
}

// AssertHost loads the modules and sets the sysctls at once (the image builder calls it before a Linux build) and
// reports what the helper refused.
func TestAssertHostLoadsAndReports(t *testing.T) {
	w := newWorld(t, reconcile.Config{})
	loaded := map[string]bool{}
	vals := map[string]string{"kern.elf64.fallback_brand": "-1"}
	var log []string
	f := run.NewFake()
	f.Add(run.Rule{Name: "kldstat", Args: []string{run.RestArgs}, Fn: func(c run.Cmd) (run.Result, error) {
		if loaded[c.Args[2]] {
			return run.Result{}, nil
		}
		return run.Result{}, &run.ExitError{Code: 1}
	}})
	f.Add(run.Rule{Name: "kldload", Args: []string{run.RestArgs}, Fn: func(c run.Cmd) (run.Result, error) {
		loaded[c.Args[0]] = true
		log = append(log, "kldload "+c.Args[0])
		return run.Result{}, nil
	}})
	f.Add(run.Rule{Name: "sysctl", Args: []string{run.RestArgs}, Fn: func(c run.Cmd) (run.Result, error) {
		k, v, _ := strings.Cut(c.Args[0], "=")
		vals[k] = v
		log = append(log, "sysctl "+c.Args[0])
		return run.Result{}, nil
	}})
	rd := func(_ context.Context, n string) (string, error) { return vals[n], nil }
	r := reconcile.New(reconcile.Config{}, reconcile.Env{Source: w, Sink: w, Actions: w, Net: w.Net, PF: w.PF, Jails: w.Jails, Run: f, Sysctl: rd, Clock: w.clock})
	want := reconcile.HostDesired{Modules: []string{"linux64", "linprocfs", "linsysfs", "fdescfs"}, Sysctls: map[string]string{"kern.elf64.fallback_brand": "3"}}
	if err := r.AssertHost(bg, want); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(log, "; "); got != "kldload linux64; kldload linprocfs; kldload linsysfs; kldload fdescfs; sysctl kern.elf64.fallback_brand=3" {
		t.Fatal(got)
	}
	log = nil
	if err := r.AssertHost(bg, want); err != nil || len(log) != 0 {
		t.Fatalf("a second call changed things: %v %v", err, log)
	}
	// a module the helper will not load is an error that names it
	f2 := run.NewFake()
	f2.Add(run.Rule{Name: "kldstat", Args: []string{run.RestArgs}, Fn: func(run.Cmd) (run.Result, error) { return run.Result{}, &run.ExitError{Code: 1} }})
	f2.Add(run.Rule{Name: "kldload", Args: []string{run.RestArgs}, Fn: func(run.Cmd) (run.Result, error) {
		return run.Result{}, &run.ExitError{Code: 1, Stderr: "forbidden"}
	}})
	r2 := reconcile.New(reconcile.Config{}, reconcile.Env{Source: w, Sink: w, Actions: w, Net: w.Net, PF: w.PF, Jails: w.Jails, Run: f2, Sysctl: rd, Clock: w.clock})
	if err := r2.AssertHost(bg, want); err == nil || !strings.Contains(err.Error(), "linux64") {
		t.Fatalf("%v", err)
	}
}

// hostFirstRead gives at the first read the host without a value it needs again by the time the pass would give it back
// (a network made after the pass read the desired state), and want at every later read.
type hostFirstRead struct {
	want, old reconcile.HostDesired
	reads     int
}

func (h *hostFirstRead) Desired(context.Context) (reconcile.Desired, error) {
	h.reads++
	if h.reads == 1 {
		return reconcile.Desired{Host: h.old}, nil
	}
	return reconcile.Desired{Host: h.want}, nil
}

// A value that something needs again by the time the pass would give it back stays: the desired state is read again
// before anything is given back.
func TestHostPassDoesNotGiveBackWhatIsNeededAgain(t *testing.T) {
	w := newWorld(t, reconcile.Config{})
	vals := map[string]string{"net.inet.ip.forwarding": "0"}
	f := run.NewFake()
	f.Add(run.Rule{Name: "sysctl", Args: []string{run.RestArgs}, Fn: func(c run.Cmd) (run.Result, error) {
		k, v, _ := strings.Cut(c.Args[0], "=")
		vals[k] = v
		return run.Result{}, nil
	}})
	rd := func(_ context.Context, n string) (string, error) { return vals[n], nil }
	want := reconcile.HostDesired{Sysctls: map[string]string{"net.inet.ip.forwarding": "1"}, Release: map[string]string{"net.inet.ip.forwarding": "0"}}
	src := &hostFirstRead{want: want}
	r := reconcile.New(reconcile.Config{}, reconcile.Env{Source: src, Sink: w, Actions: w, Net: w.Net, PF: w.PF, Jails: w.Jails, Run: f, Sysctl: rd, Clock: w.clock})
	src.reads = 1 // the first pass reads want: the daemon sets the value
	r.Pass(bg)
	if vals["net.inet.ip.forwarding"] != "1" {
		t.Fatalf("%v", vals)
	}
	src.reads = 0
	src.old = reconcile.HostDesired{Release: want.Release}
	r.Pass(bg)
	if vals["net.inet.ip.forwarding"] != "1" {
		t.Fatal("a value a network needs again was given back")
	}
}

// sysctlWorld is a runner and a reader of sysctls that keep their values in vals.
func sysctlWorld(vals map[string]string) (*run.Fake, func(context.Context, string) (string, error)) {
	f := run.NewFake()
	f.Add(run.Rule{Name: "sysctl", Args: []string{run.RestArgs}, Fn: func(c run.Cmd) (run.Result, error) {
		k, v, _ := strings.Cut(c.Args[0], "=")
		vals[k] = v
		return run.Result{}, nil
	}})
	return f, func(_ context.Context, n string) (string, error) { return vals[n], nil }
}

// A reconciler without a Source (AssertHost alone) cannot read what is wanted now, so it gives nothing back, and does
// not fail.
func TestAssertHostWithoutASourceGivesNothingBack(t *testing.T) {
	vals := map[string]string{"kern.elf64.fallback_brand": "-1"}
	f, rd := sysctlWorld(vals)
	r := reconcile.New(reconcile.Config{}, reconcile.Env{Run: f, Sysctl: rd, Clock: &fakeClock{}})
	t.Cleanup(r.Close)
	release := map[string]string{"kern.elf64.fallback_brand": "-1"}
	if err := r.AssertHost(bg, reconcile.HostDesired{Sysctls: map[string]string{"kern.elf64.fallback_brand": "3"}, Release: release}); err != nil {
		t.Fatal(err)
	}
	if err := r.AssertHost(bg, reconcile.HostDesired{Release: release}); err != nil {
		t.Fatal(err)
	}
	if vals["kern.elf64.fallback_brand"] != "3" {
		t.Fatalf("a value was given back with nothing to read what is wanted from: %v", vals)
	}
}

// A value is given back to what the desired state says now, not to what the pass read at its start.
func TestHostPassGivesBackWhatIsSaidNow(t *testing.T) {
	w := newWorld(t, reconcile.Config{})
	vals := map[string]string{"kern.elf64.fallback_brand": "-1"}
	f, rd := sysctlWorld(vals)
	src := &hostFirstRead{want: reconcile.HostDesired{Sysctls: map[string]string{"kern.elf64.fallback_brand": "3"}}}
	r := reconcile.New(reconcile.Config{}, reconcile.Env{Source: src, Sink: w, Actions: w, Net: w.Net, PF: w.PF, Jails: w.Jails, Run: f, Sysctl: rd, Clock: w.clock})
	src.reads = 1
	r.Pass(bg)
	src.reads = 0
	src.old = reconcile.HostDesired{Release: map[string]string{"kern.elf64.fallback_brand": "0"}}
	src.want = reconcile.HostDesired{Release: map[string]string{"kern.elf64.fallback_brand": "-1"}}
	r.Pass(bg)
	if vals["kern.elf64.fallback_brand"] != "-1" {
		t.Fatalf("given back to %q, not to the value said now", vals["kern.elf64.fallback_brand"])
	}
}
