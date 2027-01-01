package service_test

import (
	"context"
	"strings"
	"testing"

	"jailops.net/jailops/internal/daemon"
	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/service"
	"jailops.net/jailops/sdk/api"
)

// outsideHost is a host with one running jail web; autostart sets its boot.autostart.
func outsideHost(t *testing.T, autostart bool) (*dtest.Env, *service.Service) {
	t.Helper()
	e, s := newEnv(t)
	ctx := as(globalAdmin, dtest.SeedProject)
	j := dtest.WebJail("web")
	j.Spec.Boot.Autostart = autostart
	op, err := s.CreateJail(ctx, j)
	mustOp(t, s, op, err)
	op, err = s.JailAction(ctx, "web", api.JailAction{Action: "start"})
	mustOp(t, s, op, err)
	firstPass(t, e)
	return e, s
}

// removeOutside removes the jail the way FreeBSD's own rc.d/jail does (service jail onestop runs jail -r for every jail
// jls lists), or the way a jail whose processes all died goes away: JailOps is not asked.
func removeOutside(t *testing.T, e *dtest.Env) {
	t.Helper()
	if err := e.Jails.Remove(context.Background(), "/etc/jail.conf", dtest.SeedProject+"_web"); err != nil {
		t.Fatal(err)
	}
}

func readyReason(t *testing.T, s *service.Service) string {
	t.Helper()
	j, err := s.GetJail(as(globalAdmin, dtest.SeedProject), "web")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range j.Status.Conditions {
		if c.Type == "Ready" {
			return c.Reason
		}
	}
	return ""
}

// A jail JailOps had running that goes away without a stop of JailOps is reported: an event, its Ready condition says
// so, and doctor names it, until the next start of the jail.
func TestJailStoppedOutsideIsReported(t *testing.T) {
	e, s := outsideHost(t, false)
	seen, done := events(t, s)
	defer done()
	removeOutside(t, e)
	e.D.Reconciler().Pass(context.Background())
	if !seen("jail-stopped-outside") {
		t.Error("no event for a jail that was stopped outside JailOps")
	}
	if got := readyReason(t, s); got != "StoppedOutside" {
		t.Errorf("Ready reason of a jail stopped outside JailOps: %q", got)
	}
	c, _ := doctorCheck(s.Doctor(as(globalAdmin, "")), "jails.stopped_outside")
	if c.Status != api.DoctorWarn || !strings.Contains(c.Message, "web") {
		t.Errorf("doctor on a jail stopped outside JailOps: %+v", c)
	}
	if running(t, e, "web") {
		t.Error("a jail without boot.autostart was started again")
	}
	// the next start is the acknowledgement
	op, err := s.JailAction(as(globalAdmin, dtest.SeedProject), "web", api.JailAction{Action: "start"})
	mustOp(t, s, op, err)
	if c, _ := doctorCheck(s.Doctor(as(globalAdmin, "")), "jails.stopped_outside"); c.Status != api.DoctorOK {
		t.Errorf("doctor after the jail was started again: %+v", c)
	}
}

// A stop through JailOps is no surprise: no event, no condition.
func TestJailStoppedByJailOpsIsNotReported(t *testing.T) {
	e, s := outsideHost(t, true)
	seen, done := events(t, s)
	defer done()
	op, err := s.JailAction(as(globalAdmin, dtest.SeedProject), "web", api.JailAction{Action: "stop"})
	mustOp(t, s, op, err)
	e.D.Reconciler().Pass(context.Background())
	if seen("jail-stopped-outside") {
		t.Error("a stop through JailOps was reported as one outside it")
	}
	if got := readyReason(t, s); got != api.ConditionStopped {
		t.Errorf("Ready reason after a stop through JailOps: %q", got)
	}
	if running(t, e, "web") {
		t.Error("a jail stopped through JailOps was started again")
	}
}

// A jail with boot.autostart that was stopped outside JailOps is started again; one that keeps going away is not
// started again after a few tries within an hour (a crash loop), and its Autostart condition says why.
func TestJailWithAutostartStoppedOutsideStartsAgainUntilItLoops(t *testing.T) {
	e, s := outsideHost(t, true)
	for i := 1; i <= 3; i++ {
		removeOutside(t, e)
		e.D.Reconciler().Pass(context.Background())
		if !running(t, e, "web") {
			t.Fatalf("stop outside JailOps number %d: the jail with boot.autostart was not started again", i)
		}
	}
	removeOutside(t, e)
	e.D.Reconciler().Pass(context.Background())
	if running(t, e, "web") {
		t.Fatal("a jail that went away four times within an hour was started again")
	}
	j, err := s.GetJail(as(globalAdmin, dtest.SeedProject), "web")
	if err != nil {
		t.Fatal(err)
	}
	var auto api.Condition
	for _, c := range j.Status.Conditions {
		if c.Type == "Autostart" {
			auto = c
		}
	}
	if auto.Reason != "NotStarted" || !strings.Contains(auto.Message, "outside JailOps") {
		t.Errorf("Autostart condition of a jail that loops: %+v", auto)
	}
}

func outsideDoctor(t *testing.T, s *service.Service) api.DoctorCheck {
	t.Helper()
	c, _ := doctorCheck(s.Doctor(as(globalAdmin, "")), "jails.stopped_outside")
	return c
}

// A jail stopped outside JailOps that is deleted leaves nothing behind: doctor forgets it, and a new jail of the name
// does not inherit the condition.
func TestDeletedJailForgetsItWasStoppedOutside(t *testing.T) {
	e, s := outsideHost(t, false)
	ctx := as(globalAdmin, dtest.SeedProject)
	removeOutside(t, e)
	e.D.Reconciler().Pass(context.Background())
	op, err := s.DeleteJail(ctx, "web", -1)
	mustOp(t, s, op, err)
	if c := outsideDoctor(t, s); c.Status != api.DoctorOK {
		t.Errorf("doctor after the delete: %+v", c)
	}
	op, err = s.CreateJail(ctx, dtest.WebJail("web"))
	mustOp(t, s, op, err)
	if got := readyReason(t, s); got == "StoppedOutside" {
		t.Error("a new jail of the name inherited the condition of the deleted one")
	}
}

// A renamed jail takes the condition along; the old name is not named any more.
func TestRenamedJailTakesItsStopOutsideAlong(t *testing.T) {
	e, s := outsideHost(t, false)
	ctx := as(globalAdmin, dtest.SeedProject)
	removeOutside(t, e)
	e.D.Reconciler().Pass(context.Background())
	op, _, err := s.RenameJail(ctx, "web", service.RenameOptions{NewName: "www", Expect: -1})
	mustOp(t, s, op, err)
	c := outsideDoctor(t, s)
	if strings.Contains(c.Message, "/web ") || !strings.Contains(c.Message, "/www ") {
		t.Errorf("doctor after the rename: %+v", c)
	}
}

// An operator who stops a jail that had already gone (before the loop saw it) stopped it on purpose: no event, and a
// jail with autostart is not started again.
func TestStopOfAJailThatWasGoneIsOnPurpose(t *testing.T) {
	e, s := outsideHost(t, true)
	seen, done := events(t, s)
	defer done()
	removeOutside(t, e)
	op, err := s.JailAction(as(globalAdmin, dtest.SeedProject), "web", api.JailAction{Action: "stop"})
	mustOp(t, s, op, err)
	e.D.Reconciler().Pass(context.Background())
	if running(t, e, "web") {
		t.Error("a jail the operator stopped was started again")
	}
	if seen("jail-stopped-outside") {
		t.Error("a stop of the operator was reported as one outside JailOps")
	}
}

// reconcile.autostart: false starts nothing by itself, after a stop outside JailOps neither.
func TestNoRestartWithoutReconcileAutostart(t *testing.T) {
	off := false
	e := dtest.New(t, dtest.Options{Mutate: func(c *daemon.Config) { c.Reconcile.Autostart = &off }})
	e.Seed()
	s := e.D.Service()
	ctx := as(globalAdmin, dtest.SeedProject)
	j := dtest.WebJail("web")
	j.Spec.Boot.Autostart = true
	op, err := s.CreateJail(ctx, j)
	mustOp(t, s, op, err)
	op, err = s.JailAction(ctx, "web", api.JailAction{Action: "start"})
	mustOp(t, s, op, err)
	firstPass(t, e)
	removeOutside(t, e)
	e.D.Reconciler().Pass(context.Background())
	if running(t, e, "web") {
		t.Error("a jail was started again although reconcile.autostart is off")
	}
	if got := readyReason(t, s); got != "StoppedOutside" {
		t.Errorf("Ready reason: %q", got)
	}
}

// Jails stopped outside JailOps together come back in the order of the boot: a dependency first, also one without
// autostart, and the pass that starts them reports them running.
func TestJailsStoppedOutsideComeBackInBootOrder(t *testing.T) {
	e, s := newEnv(t)
	ctx := as(globalAdmin, dtest.SeedProject)
	db := dtest.WebJail("db")
	web := dtest.WebJail("web")
	web.Spec.Boot.Autostart = true
	web.Spec.Boot.Depends = []string{"db"}
	for _, j := range []api.Jail{db, web} {
		op, err := s.CreateJail(ctx, j)
		mustOp(t, s, op, err)
		op, err = s.JailAction(ctx, j.Metadata.Name, api.JailAction{Action: "start"})
		mustOp(t, s, op, err)
	}
	firstPass(t, e)
	for _, n := range []string{"web", "db"} {
		if err := e.Jails.Remove(context.Background(), "/etc/jail.conf", dtest.SeedProject+"_"+n); err != nil {
			t.Fatal(err)
		}
	}
	before := len(e.Jails.Calls())
	e.D.Reconciler().Pass(context.Background())
	var started []string
	for _, c := range e.Jails.Calls()[before:] {
		if c.Op == "create" {
			started = append(started, c.Name)
		}
	}
	if strings.Join(started, " ") != dtest.SeedProject+"_db "+dtest.SeedProject+"_web" {
		t.Fatalf("started again: %v, want the dependency db, then web", started)
	}
	if got := readyReason(t, s); got != "Running" {
		t.Errorf("Ready of web after the pass that started it: %q", got)
	}
}
