package service_test

import (
	"context"
	"strings"
	"testing"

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
