package service_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/jailaudit"
	"jailops.net/jailops/internal/service"
	"jailops.net/jailops/sdk/api"
)

// A running jail keeps the prompt files of an earlier release, or of an earlier jails.prompt_color, until its next start,
// and jails are not stopped for an upgrade: the doctor and the audit name it and the command that rewrites them, and
// shell-setup clears it. A stopped jail is not named: its next start writes the files.
func TestStalePromptOfARunningJailIsReported(t *testing.T) {
	e, s := tickingEnv(t)
	alpha := as(globalAdmin, dtest.SeedProject)
	run := func(op api.Operation, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if got := wait(t, s, op); got.Status != api.OpSuccess {
			t.Fatalf("%+v\n%s", got, e.Log())
		}
	}
	stale := func() (api.DoctorCheck, bool) {
		t.Helper()
		return doctorCheck(s.Doctor(alpha), "jail.prompt")
	}
	auditShell := func() api.JailAuditCheck {
		t.Helper()
		a, err := s.JailAudit(alpha, "web", true)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range a.Checks {
			if c.ID == "shell.prompt" {
				return c
			}
		}
		t.Fatalf("no shell.prompt: %+v", a.Checks)
		return api.JailAuditCheck{}
	}
	// root's shell is the jail's (the daemon of the tests makes jails with bash) and .shrc has the block
	e.Files.Audit = jailaudit.Facts{Accounts: jailaudit.Accounts{Read: true, RootShell: api.BashPath}, ShrcPrompt: true}
	run(s.CreateJail(alpha, dtest.WebJail("web")))
	run(s.JailAction(alpha, "web", api.JailAction{Action: "start"}))
	if c, ok := stale(); ok {
		t.Fatalf("a jail with current files is named: %+v", c)
	}
	if c := auditShell(); strings.Contains(c.Detail, "older") {
		t.Fatalf("current files: %+v", c)
	}
	// the files of an earlier release
	service.SetShellFormat(s, "alpha_web", 1)
	c, ok := stale()
	if !ok || c.Status != api.DoctorInfo || !strings.Contains(c.Message, "alpha/web") || !strings.HasPrefix(c.Hint, "jailops jail shell-setup NAME --project PROJECT") {
		t.Fatalf("doctor: %+v %v", c, ok)
	}
	if a := auditShell(); a.Result != api.AuditInfo || !strings.Contains(a.Detail, "older") || a.Fix != "jailops jail shell-setup web rewrites them now, without a restart" {
		t.Fatalf("audit: %+v", a)
	}
	run(s.ShellSetupJail(alpha, "web", api.ShellSetupRequest{}))
	if c, ok := stale(); ok {
		t.Fatalf("shell-setup did not clear it: %+v", c)
	}
	// a changed jails.prompt_color: the jail's default prompt differs from what it would get now
	service.SetPromptColor(s, 196)
	if _, ok := stale(); !ok {
		t.Fatal("a changed prompt_color is not named")
	}
	// a stopped jail gets the files at its next start
	run(s.JailAction(alpha, "web", api.JailAction{Action: "stop"}))
	if c, ok := stale(); ok {
		t.Fatalf("a stopped jail is named: %+v", c)
	}
}

// shellAudit is the shell.prompt check of an audit with suggestions.
func shellAudit(t *testing.T, s *service.Service, ctx context.Context, name string) api.JailAuditCheck {
	t.Helper()
	a, err := s.JailAudit(ctx, name, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range a.Checks {
		if c.ID == "shell.prompt" {
			return c
		}
	}
	t.Fatalf("no shell.prompt: %+v", a.Checks)
	return api.JailAuditCheck{}
}

// runOK returns a function that waits for an operation and fails the test unless it succeeded.
func runOK(t *testing.T, e *dtest.Env, s *service.Service) func(api.Operation, error) {
	return func(op api.Operation, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if got := wait(t, s, op); got.Status != api.OpSuccess {
			t.Fatalf("%+v\n%s", got, e.Log())
		}
	}
}

// The audit reads the shell and the prompt the jail has with its profiles: a profile's prompt none asks for no block in
// /root/.shrc, and a jail whose prompt is empty (one JailOps leaves alone) neither.
func TestAuditShellReadsTheEffectiveSpec(t *testing.T) {
	e, s := tickingEnv(t)
	alpha := as(globalAdmin, dtest.SeedProject)
	e.Files.Audit = jailaudit.Facts{Accounts: jailaudit.Accounts{Read: true, RootShell: api.ShPath}}
	service.SetJailDefaults(s, "", "")
	if _, err := s.CreateProfile(alpha, api.Profile{Metadata: api.ObjectMeta{Name: "quiet"}, Spec: api.ProfileSpec{Config: map[string]string{"prompt": api.PromptNone}}}); err != nil {
		t.Fatal(err)
	}
	quiet := dtest.WebJail("quiet")
	quiet.Spec.Profiles = []string{"quiet"}
	runOK(t, e, s)(s.CreateJail(alpha, quiet))
	runOK(t, e, s)(s.CreateJail(alpha, dtest.WebJail("plain")))
	for name, want := range map[string]string{"quiet": "without a JailOps prompt", "plain": "leaves the prompt of this jail alone"} {
		runOK(t, e, s)(s.JailAction(alpha, name, api.JailAction{Action: "start"}))
		if c := shellAudit(t, s, alpha, name); c.Result != api.AuditPass || !strings.Contains(c.Detail, want) {
			t.Errorf("%s: %+v", name, c)
		}
	}
}

// The command the doctor and the audit name for older prompt files rewrites them and changes nothing else: a jail made
// with sh keeps sh when jails.shell became bash later.
func TestShellSetupOfAStalePromptKeepsTheShell(t *testing.T) {
	e, s := tickingEnv(t)
	alpha := as(globalAdmin, dtest.SeedProject)
	service.SetJailDefaults(s, api.ShellSh, api.PromptDefault)
	runOK(t, e, s)(s.CreateJail(alpha, dtest.WebJail("web")))
	runOK(t, e, s)(s.JailAction(alpha, "web", api.JailAction{Action: "start"}))
	shrc := "/jailops/projects/alpha/jails/web/root" + api.ShrcPath
	e.Files.Put(shrc, []byte("PS1='host$ '\n# BEGIN jailops shell\nold\n# END jailops shell\nPS1='mine$ '\n"))
	service.SetShellFormat(s, "alpha_web", 1)
	service.SetJailDefaults(s, api.ShellBash, api.PromptDefault)
	runOK(t, e, s)(s.ShellSetupJail(alpha, "web", api.ShellSetupRequest{}))
	j, err := s.GetJail(alpha, "web")
	if err != nil {
		t.Fatal(err)
	}
	if j.Spec.Shell != "" || j.Spec.Prompt != api.PromptDefault {
		t.Fatalf("shell-setup changed the keys: shell %q prompt %q", j.Spec.Shell, j.Spec.Prompt)
	}
	if got := e.File(shrc); !strings.Contains(got, api.PromptFile) || !strings.HasSuffix(got, "PS1='mine$ '\n") {
		t.Fatalf("/root/.shrc: %q", got)
	}
	if c := service.DoctorPrompt(s, alpha); len(c) != 0 {
		t.Fatalf("%+v", c)
	}
}

// The doctor lists the running jails once, and only when a jail's files are older; the audit knows whether the jail
// runs and does not ask again. Each read is a run of jls on a host.
func TestStalePromptReadsTheRunningJailsOnce(t *testing.T) {
	e, s := tickingEnv(t)
	alpha := as(globalAdmin, dtest.SeedProject)
	names := []string{"a", "b", "c", "d", "e", "f", "g"}
	for _, n := range names {
		runOK(t, e, s)(s.CreateJail(alpha, dtest.WebJail(n)))
		runOK(t, e, s)(s.JailAction(alpha, n, api.JailAction{Action: "start"}))
	}
	before := e.Jails.Reads()
	if c := service.DoctorPrompt(s, alpha); len(c) != 0 || e.Jails.Reads() != before {
		t.Fatalf("current files: %+v, %d reads", c, e.Jails.Reads()-before)
	}
	auditReads := func() int {
		n := e.Jails.Reads()
		shellAudit(t, s, alpha, "a")
		return e.Jails.Reads() - n
	}
	current := auditReads()
	for _, n := range names {
		service.SetShellFormat(s, "alpha_"+n, 1)
	}
	before = e.Jails.Reads()
	c := service.DoctorPrompt(s, alpha)
	if got := e.Jails.Reads() - before; got != 1 {
		t.Fatalf("%d reads of the running jails, want 1", got)
	}
	if len(c) != 1 || c[0].Status != api.DoctorInfo || !strings.Contains(c[0].Message, "alpha/a, alpha/b, alpha/c, alpha/d, alpha/e and 2 more") ||
		c[0].Hint != "jailops jail shell-setup NAME --project PROJECT rewrites the prompt files of a running jail now, without a restart" {
		t.Fatalf("%+v", c)
	}
	if got := auditReads(); got != current {
		t.Fatalf("the audit of older files reads the running jails %d times, %d for current ones", got, current)
	}
}

// With prompt none the block of /root/.shrc is removed, and the steps say so.
func TestShellSetupSaysTheBlockWasRemoved(t *testing.T) {
	e, s := tickingEnv(t)
	alpha := as(globalAdmin, dtest.SeedProject)
	j := dtest.WebJail("web")
	j.Spec.Prompt = api.PromptNone
	runOK(t, e, s)(s.CreateJail(alpha, j))
	runOK(t, e, s)(s.JailAction(alpha, "web", api.JailAction{Action: "start"}))
	shrc := "/jailops/projects/alpha/jails/web/root" + api.ShrcPath
	e.Files.Put(shrc, []byte("PS1='host$ '\n# BEGIN jailops shell\nold\n# END jailops shell\n"))
	op, err := s.ShellSetupJail(alpha, "web", api.ShellSetupRequest{})
	if err != nil {
		t.Fatal(err)
	}
	got := wait(t, s, op)
	var res api.ShellSetupResult
	if err := json.Unmarshal(got.Metadata, &res); err != nil {
		t.Fatalf("%v: %+v", err, got)
	}
	if !slices.Contains(res.Steps, "removed the jailops block of "+api.ShrcPath) || e.File(shrc) != "PS1='host$ '\n" {
		t.Fatalf("%q %q", res.Steps, e.File(shrc))
	}
}
