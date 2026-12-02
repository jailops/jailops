package server_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/service"
	"jailops.net/jailops/sdk/api"
)

// orphanEnv is a host whose consoles live grace without a viewer; the exec limits stay off (the default).
func orphanEnv(t *testing.T, grace time.Duration) *dtest.Env {
	t.Helper()
	e := dtest.New(t, dtest.Options{KeepAlive: 50 * time.Millisecond, ConsoleGrace: grace})
	e.Seed()
	startedWeb(t, e)
	return e
}

// openConsole opens a console running argv and returns its id, or "" with the status when it is refused.
func openConsole(t *testing.T, e *dtest.Env, tok, argv string) (string, int) {
	t.Helper()
	code, body := e.Raw("POST", "/api/v1/jails/web/console?project="+dtest.SeedProject, tok, `{"argv":["`+argv+`"]}`)
	if code != 200 {
		return "", code
	}
	var open struct {
		Metadata struct{ ID string } `json:"metadata"`
	}
	if err := json.Unmarshal([]byte(body), &open); err != nil || open.Metadata.ID == "" {
		t.Fatalf("%v %s", err, body)
	}
	return open.Metadata.ID, code
}

func consolePath(id, tail string) string {
	return "/api/v1/jails/web/console/" + id + tail + "?project=" + dtest.SeedProject
}

// exitOf reattaches to an ended session from its start and returns its exit status (-3: the stream ended without one).
func exitOf(t *testing.T, e *dtest.Env, tok, id string) int {
	t.Helper()
	r := openOutput(t, e.HTTP.URL, consolePath(id, "/output"), tok, "0")
	defer r.resp.Body.Close()
	for {
		_, _, exit := r.next()
		if exit != -2 {
			return exit
		}
	}
}

// A console whose viewer went away (a closed browser tab) gets the hangup after the grace, and its slot is free:
// with every slot of the identity held by such consoles, a new one is busy until then.
func TestConsoleWithoutViewerEndsAfterTheGrace(t *testing.T) {
	grace := 600 * time.Millisecond
	e := orphanEnv(t, grace)
	tok := e.Token(api.PermAdmin)
	var ids []string
	for range 8 {
		id, code := openConsole(t, e, tok, "sleep")
		if code != 200 {
			t.Fatalf("open: %d", code)
		}
		ids = append(ids, id)
	}
	// the first one had a viewer, which went away
	viewer := openOutput(t, e.HTTP.URL, consolePath(ids[0], "/output"), tok, "")
	viewer.resp.Body.Close()
	if _, code := openConsole(t, e, tok, "sleep"); code != 409 {
		t.Fatalf("a ninth console of one identity: %d", code)
	}
	deadline := time.Now().Add(grace + 5*time.Second)
	for {
		id, code := openConsole(t, e, tok, "sleep")
		if code == 200 {
			_, _ = e.Raw("DELETE", consolePath(id, ""), tok, "")
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the slots of consoles without a viewer are still held: %d", code)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// every one of them is ended (and audited), and the command got the hangup (128+1), as an ssh session whose
	// connection dropped
	for n := 0; n < len(ids); {
		l, err := e.D.Service().ListAudit(sysCtx, service.AuditQuery{})
		if err != nil {
			t.Fatal(err)
		}
		n = 0
		for _, a := range l {
			if strings.Contains(a.Detail, "console ended: no viewer for") {
				n++
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d audit entries for %d consoles ended without a viewer", n, len(ids))
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, id := range ids {
		if code := exitOf(t, e, tok, id); code != 129 {
			t.Fatalf("a console without a viewer ended with %d, want 129", code)
		}
	}
}

// A viewer that reconnects within the grace (a network blip, Last-Event-ID) finds the session as it was, and a session
// with a viewer is not ended however long it is quiet: the exec limits are off.
func TestConsoleReattachWithinTheGraceKeepsIt(t *testing.T) {
	grace := 800 * time.Millisecond
	e := orphanEnv(t, grace)
	tok := e.Token(api.PermAdmin)
	id, code := openConsole(t, e, tok, "cat")
	if code != 200 {
		t.Fatalf("open: %d", code)
	}
	first := openOutput(t, e.HTTP.URL, consolePath(id, "/output"), tok, "")
	first.resp.Body.Close()
	time.Sleep(grace / 2)
	again := openOutput(t, e.HTTP.URL, consolePath(id, "/output"), tok, "")
	// attached for more than twice the grace without a byte moving
	time.Sleep(2 * grace)
	if code, b := e.Raw("POST", consolePath(id, "/input"), tok, `{"data":"still here\n"}`); code != 200 {
		t.Fatalf("input after the reattach: %d %s", code, b)
	}
	var got string
	for !strings.Contains(got, "still here") {
		_, text, exit := again.next()
		if exit != -2 {
			t.Fatalf("the session ended with %d, got %q", exit, got)
		}
		got += text
	}
	_, _ = e.Raw("DELETE", consolePath(id, ""), tok, "")
}

// A console nobody watches ends when its credential is revoked, well before the grace: the check does not depend on a
// viewer.
func TestConsoleWithoutViewerEndsWhenItsTokenIsDeleted(t *testing.T) {
	e := orphanEnv(t, time.Hour)
	tk, err := e.D.Service().CreateToken(sysCtx, api.Token{Metadata: api.ObjectMeta{Name: "orphan"}, Spec: api.TokenSpec{Permission: api.PermOperator, Global: true}})
	if err != nil {
		t.Fatal(err)
	}
	_, code := openConsole(t, e, tk.Secret, "sleep")
	if code != 200 {
		t.Fatalf("open: %d", code)
	}
	// never watched (a tab closed before its stream began): an attached viewer's own stream would end it instead
	if err := e.D.Service().DeleteToken(sysCtx, "orphan"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		l, err := e.D.Service().ListAudit(sysCtx, service.AuditQuery{})
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range l {
			if strings.Contains(a.Detail, "console ended: the credential was revoked") {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the console of a deleted token without a viewer is still running")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
