package service_test

import (
	"strings"
	"testing"

	"jailops.net/jailops/internal/daemon/dtest"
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
	if !ok || c.Status != api.DoctorInfo || !strings.Contains(c.Message, "alpha/web") || !strings.Contains(c.Hint, "jailops jail shell-setup web --project alpha") {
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
