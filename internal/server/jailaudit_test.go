package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"jailops.net/jailops/internal/daemon"
	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/jailaudit"
	"jailops.net/jailops/internal/sys/jailos"
	"jailops.net/jailops/internal/sys/run"
	"jailops.net/jailops/sdk"
	"jailops.net/jailops/sdk/api"
)

// The audit of a running jail: operator in the project, never readonly; the helper's facts become the checks, nothing
// runs in the jail, the jail parameters come from the rendered jail.conf; a host without a vulnerability database is
// not checked, not a failure; the suggestions come only with suggest=true and never count; a critical finding sends
// jail-audit-critical and the doctor names the jail; the jail keeps running.
func TestJailAudit(t *testing.T) {
	e := seeded(t)
	ctx := ctxT(t)
	startJailIn(t, e.Admin, dtest.WebJail("shop"))
	e.Files.Audit = jailaudit.Facts{
		Accounts:   jailaudit.Accounts{Read: true, Root: jailaudit.PassLocked, Toor: jailaudit.PassLocked, RootShell: "/bin/sh", UID0: []string{"backdoor"}},
		OwnersRead: true,
		Texts:      map[string]string{"/etc/rc.conf": "cron_flags=\"-J 60\"\n"},
		Mounts:     []jailaudit.Mount{{Path: "/srv/data"}},
	}
	var inJail [][]string
	e.Jails.SetExecFn(func(jail string, o jailos.ExecOpts) (run.Result, error) {
		inJail = append(inJail, o.Argv)
		return run.Result{}, nil
	})
	if _, err := e.Scoped(api.PermReadonly, dtest.SeedProject).Jails().Audit(ctx, "shop"); !api.IsCode(err, api.CodeForbidden) {
		t.Fatalf("readonly: %v", err)
	}
	evctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	events := e.Events(evctx, e.Admin)
	a, err := e.Scoped(api.PermOperator, dtest.SeedProject).Jails().Audit(ctx, "shop")
	if err != nil {
		t.Fatalf("%v\n%s", err, e.Log())
	}
	got := map[string]api.JailAuditCheck{}
	for _, c := range a.Checks {
		got[c.ID] = c
		if c.Suggestion {
			t.Errorf("a suggestion without suggest: %+v", c)
		}
	}
	if a.Jail != "shop" || !a.Running || a.Critical != 1 || a.Warnings != 0 || got["accounts.uid0"].Result != api.AuditCritical || !strings.Contains(got["accounts.uid0"].Detail, "backdoor") {
		t.Fatalf("%+v", a)
	}
	if _, ok := got["ports.listening"]; ok {
		t.Fatalf("ports.listening: %+v", got["ports.listening"])
	}
	if c := got["jail.enforce_statfs"]; c.Result != api.AuditPass {
		t.Fatalf("enforce_statfs: %+v", c)
	}
	for _, id := range []string{"pkg.vulnerabilities", "base.updates"} {
		if c := got[id]; c.Result != api.AuditInfo || !strings.HasPrefix(c.Detail, "not checked: ") {
			t.Fatalf("%s: %+v", id, c)
		}
	}
	if len(inJail) != 0 {
		t.Fatalf("ran in the jail: %v", inJail)
	}
	s, err := e.Scoped(api.PermOperator, dtest.SeedProject).Jails().AuditWith(ctx, "shop", sdk.AuditOptions{Suggest: true})
	if err != nil {
		t.Fatal(err)
	}
	sg := map[string]api.JailAuditCheck{}
	for _, c := range s.Checks {
		sg[c.ID] = c
	}
	if c := sg["cron.jitter"]; !c.Suggestion || c.Result != api.AuditPass {
		t.Fatalf("cron: %+v", c)
	}
	// a mount without nosuid is a note among the suggestions, not a warning
	if c := sg["volumes.nosuid"]; !c.Suggestion || c.Result != api.AuditInfo || s.Critical != 1 || s.Warnings != 0 {
		t.Fatalf("volumes: %+v %d %d", c, s.Critical, s.Warnings)
	}
	for ev := range events {
		var le api.LifecycleEvent
		if json.Unmarshal(ev.Metadata, &le) == nil && le.Action == "jail-audit-critical" && le.Source == "/api/v1/jails/shop" {
			cancel()
			break
		}
	}
	if evctx.Err() == context.DeadlineExceeded {
		t.Fatal("no jail-audit-critical event")
	}
	rep, err := e.Admin.Doctor(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range rep.Checks {
		if c.Name == "jail.audit" {
			found = c.Status == api.DoctorFail && strings.Contains(c.Message, "jail alpha/shop") && strings.Contains(c.Message, "accounts.uid0")
		}
	}
	if !found {
		t.Fatalf("doctor: %+v", rep.Checks)
	}
	if j, err := e.Admin.Jails().Get(ctx, "shop"); err != nil || j.Status.Power != api.PowerRunning {
		t.Fatalf("the audit changed the jail: %s %v", j.Status.Power, err)
	}
}

// The processes of a running jail come from the host's ps for the jail's id (top.JailPS), nothing runs in the jail: a
// process as root besides the base's own warns and is named, one of another user is no finding. A jail that runs nothing
// passes. A host whose daemon user cannot see the jail's processes (security.bsd.see_other_uids, see_other_gids or
// see_jail_proc is 0), a sysctl that cannot be read, a ps that fails (with what it wrote to stderr) and a stopped jail
// say why the check was not made. Which exit of ps is a failure is top.TestJailPS's.
func TestJailAuditRootProcesses(t *testing.T) {
	var mu sync.Mutex
	var psArgs [][]string
	ps := " 0 812 1 syslogd\n 0 840 1 cron\n 0 901 1 sleep\n 1001 902 1 sleep\n"
	psFail := "" // a shell command whose failure ps returns, wrapped as top.ExecDirect wraps it
	see, sysctlFails := "security.bsd.see_other_uids=1\nsecurity.bsd.see_other_gids=1\nsecurity.bsd.see_jail_proc=1\n", false
	e := dtest.New(t, dtest.Options{Clients: func(c *daemon.Clients) {
		c.HostExec = func(_ context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if name == "sysctl" && slices.Equal(args, []string{"-e", "security.bsd.see_other_uids", "security.bsd.see_other_gids", "security.bsd.see_jail_proc"}) {
				if sysctlFails {
					return nil, errors.New("sysctl: signal: killed")
				}
				return []byte(see), nil
			}
			if name != "ps" {
				return nil, errors.New("not scripted")
			}
			psArgs = append(psArgs, args)
			if ps == "" || psFail != "" {
				// no process matches: exit status 1 and nothing on stderr
				sh := psFail
				if sh == "" {
					sh = "exit 1"
				}
				_, err := exec.Command("sh", "-c", sh).Output()
				return []byte(ps), fmt.Errorf("ps: %w", err)
			}
			return []byte(ps), nil
		}
	}})
	e.Seed()
	ctx := ctxT(t)
	startJailIn(t, e.Admin, dtest.WebJail("shop"))
	e.Files.Audit = jailaudit.Facts{Accounts: jailaudit.Accounts{Read: true, Root: jailaudit.PassLocked, Toor: jailaudit.PassLocked, RootShell: "/bin/sh"}, OwnersRead: true}
	var inJail [][]string
	e.Jails.SetExecFn(func(jail string, o jailos.ExecOpts) (run.Result, error) {
		inJail = append(inJail, o.Argv)
		return run.Result{}, nil
	})
	op := e.Scoped(api.PermOperator, dtest.SeedProject)
	check := func() (api.JailAudit, api.JailAuditCheck) {
		t.Helper()
		a, err := op.Jails().Audit(ctx, "shop")
		if err != nil {
			t.Fatalf("%v\n%s", err, e.Log())
		}
		for _, c := range a.Checks {
			if c.ID == "processes.root" {
				return a, c
			}
		}
		t.Fatalf("no processes.root: %+v", a.Checks)
		return a, api.JailAuditCheck{}
	}
	set := func(f func()) {
		mu.Lock()
		defer mu.Unlock()
		f()
	}
	a, c := check()
	if c.Result != api.AuditWarn || c.Detail != "processes that run as root: sleep (pid 901)" || a.Warnings == 0 {
		t.Fatalf("%+v (%d warning(s))", c, a.Warnings)
	}
	j, err := e.Admin.Jails().Get(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"-J", strconv.Itoa(j.Status.JID), "-o", "uid=", "-o", "pid=", "-o", "ppid=", "-o", "comm="}; len(psArgs) != 1 || !slices.Equal(psArgs[0], want) || j.Status.JID == 0 {
		t.Fatalf("ps %v, want %v", psArgs, want)
	}
	if len(inJail) != 0 {
		t.Fatalf("ran in the jail: %v", inJail)
	}
	set(func() { ps = "" })
	if _, c = check(); c.Result != api.AuditPass {
		t.Fatalf("a jail that runs nothing: %+v", c)
	}
	// a failed ps: its own words, once
	set(func() { ps, psFail = "", "echo 'ps: Invalid jail id: 7' >&2; exit 1" })
	if _, c = check(); c.Result != api.AuditInfo || c.Detail != "not checked: ps: exit status 1: ps: Invalid jail id: 7" {
		t.Fatalf("ps failed: %+v", c)
	}
	set(func() { ps, psFail = " 0 901 1 sleep\n", "exit 1" })
	if _, c = check(); c.Result != api.AuditInfo || c.Detail != "not checked: ps: exit status 1" {
		t.Fatalf("ps failed after a line: %+v", c)
	}
	set(func() { psFail = "" })
	for _, name := range []string{"security.bsd.see_other_uids", "security.bsd.see_other_gids", "security.bsd.see_jail_proc"} {
		set(func() {
			see = strings.ReplaceAll("security.bsd.see_other_uids=1\nsecurity.bsd.see_other_gids=1\nsecurity.bsd.see_jail_proc=1\n", name+"=1", name+"=0")
		})
		if _, c = check(); c.Result != api.AuditInfo || c.Detail != "not checked: "+name+" is 0 on the host: the daemon's user does not see the processes of the jail" {
			t.Fatalf("hidden by %s: %+v", name, c)
		}
	}
	// a sysctl that fails without a word is not a host that hides nothing
	calls := len(psArgs)
	set(func() { sysctlFails = true })
	if _, c = check(); c.Result != api.AuditInfo || !strings.Contains(c.Detail, "cannot be read: sysctl: signal: killed") || len(psArgs) != calls {
		t.Fatalf("sysctl failed: %+v (ps %d -> %d)", c, calls, len(psArgs))
	}
	stop, err := e.Admin.Jails().Stop(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stop.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	if a, c = check(); a.Running || c.Result != api.AuditInfo || c.Detail != "not checked: the jail is stopped: the processes of a running jail are read" || len(psArgs) != calls {
		t.Fatalf("stopped: %+v (ps %d -> %d)", c, calls, len(psArgs))
	}
}
