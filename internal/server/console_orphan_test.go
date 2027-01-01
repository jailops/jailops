package server_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"jailops.net/jailops/internal/auth"
	"jailops.net/jailops/internal/daemon"
	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/server"
	"jailops.net/jailops/internal/service"
	"jailops.net/jailops/internal/store"
	"jailops.net/jailops/sdk/api"
)

// orphanEnv is a host whose consoles live grace without a viewer; the exec limits stay off (the default).
func orphanEnv(t *testing.T, grace time.Duration) *dtest.Env {
	t.Helper()
	return consoleEnv(t, dtest.Options{KeepAlive: 50 * time.Millisecond, ConsoleGrace: grace})
}

func consoleEnv(t *testing.T, o dtest.Options) *dtest.Env {
	t.Helper()
	e := dtest.New(t, o)
	e.Seed()
	startedWeb(t, e)
	return e
}

// consoleAudits counts the audit entries whose detail holds text.
func consoleAudits(t *testing.T, e *dtest.Env, text string) int {
	t.Helper()
	l, err := e.D.Service().ListAudit(sysCtx, service.AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, a := range l {
		if strings.Contains(a.Detail, text) {
			n++
		}
	}
	return n
}

// waitEnded waits until the console session id has ended and returns when it saw that.
func waitEnded(t *testing.T, e *dtest.Env, id string, within time.Duration) time.Time {
	t.Helper()
	for deadline := time.Now().Add(within); ; {
		if server.ConsoleEnded(e.D.Server(), id) {
			return time.Now()
		}
		if time.Now().After(deadline) {
			t.Fatal("the console session is still running")
		}
		time.Sleep(10 * time.Millisecond)
	}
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
	grace := time.Second
	e := orphanEnv(t, grace)
	tok := e.Token(api.PermAdmin)
	id, code := openConsole(t, e, tok, "cat")
	if code != 200 {
		t.Fatalf("open: %d", code)
	}
	first := openOutput(t, e.HTTP.URL, consolePath(id, "/output"), tok, "")
	first.resp.Body.Close()
	// most of the grace is left for the reconnect round trip on a busy machine
	time.Sleep(grace / 5)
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
	if err := e.D.Service().DeleteToken(sysCtx, "orphan", service.AnyGeneration); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for consoleAudits(t, e, "console ended: the credential is no longer valid") == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the console of a deleted token without a viewer is still running")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A credential revoked just before the grace runs out is a revoked credential: the kill and its own audit entry, not
// the hangup of a console nobody came back to.
func TestConsoleRevokedAtTheGraceIsKilled(t *testing.T) {
	grace := 600 * time.Millisecond
	// the first check runs once the grace is over
	e := consoleEnv(t, dtest.Options{KeepAlive: grace, ConsoleGrace: grace})
	tk, err := e.D.Service().CreateToken(sysCtx, api.Token{Metadata: api.ObjectMeta{Name: "late"}, Spec: api.TokenSpec{Permission: api.PermOperator, Global: true}})
	if err != nil {
		t.Fatal(err)
	}
	id, code := openConsole(t, e, tk.Secret, "sleep")
	if code != 200 {
		t.Fatalf("open: %d", code)
	}
	if err := e.D.Service().DeleteToken(sysCtx, "late", service.AnyGeneration); err != nil {
		t.Fatal(err)
	}
	waitEnded(t, e, id, 5*time.Second)
	if n, hup := consoleAudits(t, e, "console ended: the credential is no longer valid"), consoleAudits(t, e, "console ended: no viewer"); n != 1 || hup != 0 {
		t.Fatalf("%d entries for the revoked credential, %d for no viewer", n, hup)
	}
}

// A watched console whose credential is revoked ends as an unwatched one does: one audit entry, the kill, and the end
// of its input (cat here ends only with its input), before the viewer's stream ends.
func TestWatchedConsoleEndsWhenItsTokenIsDeleted(t *testing.T) {
	e := orphanEnv(t, time.Hour)
	tk, err := e.D.Service().CreateToken(sysCtx, api.Token{Metadata: api.ObjectMeta{Name: "watched"}, Spec: api.TokenSpec{Permission: api.PermOperator, Global: true}})
	if err != nil {
		t.Fatal(err)
	}
	id, code := openConsole(t, e, tk.Secret, "cat")
	if code != 200 {
		t.Fatalf("open: %d", code)
	}
	viewer := openOutput(t, e.HTTP.URL, consolePath(id, "/output"), tk.Secret, "")
	if err := e.D.Service().DeleteToken(sysCtx, "watched", service.AnyGeneration); err != nil {
		t.Fatal(err)
	}
	for {
		if _, _, exit := viewer.next(); exit != -2 {
			break
		}
	}
	if n := consoleAudits(t, e, "console ended: the credential is no longer valid"); n != 1 {
		t.Fatalf("%d audit entries when the viewer's stream ended", n)
	}
	waitEnded(t, e, id, 5*time.Second)
	time.Sleep(200 * time.Millisecond) // a few checks without a viewer: they add no second entry
	if n := consoleAudits(t, e, "console ended: the credential is no longer valid"); n != 1 {
		t.Fatalf("%d audit entries", n)
	}
}

// A console that ignores the hangup gets the kill ConsoleHangupWait later, at once and not at the next check.
func TestConsoleIgnoringTheHangupIsKilled(t *testing.T) {
	const wait = 100 * time.Millisecond
	grace := 1500 * time.Millisecond
	// the checks run once per grace: a kill that waited for the next one would come a grace after the hangup
	e := consoleEnv(t, dtest.Options{KeepAlive: grace, ConsoleGrace: grace, ConsoleHangupWait: wait})
	tok := e.Token(api.PermAdmin)
	id, code := openConsole(t, e, tok, "nohup")
	if code != 200 {
		t.Fatalf("open: %d", code)
	}
	for deadline := time.Now().Add(3 * grace); consoleAudits(t, e, "console ended: no viewer") == 0; {
		if time.Now().After(deadline) {
			t.Fatal("no hangup")
		}
		time.Sleep(10 * time.Millisecond)
	}
	hup := time.Now()
	if took := waitEnded(t, e, id, 3*grace).Sub(hup); took > grace*2/3 {
		t.Fatalf("the kill came %s after the hangup, want about %s", took, wait)
	}
	if code := exitOf(t, e, tok, id); code != 137 {
		t.Fatalf("exit %d, want 137", code)
	}
}

// Consoles opened and ended in a loop do not pile up: the ended sessions kept for their exit status are bounded, and
// one nobody watches keeps only the end of its output.
func TestEndedConsolesKeptAreBounded(t *testing.T) {
	e := orphanEnv(t, time.Hour)
	tok := e.Token(api.PermAdmin)
	for range 30 {
		id, code := openConsole(t, e, tok, "exit")
		if code != 200 {
			t.Fatalf("open: %d", code)
		}
		if code := exitOf(t, e, tok, id); code != 0 {
			t.Fatalf("exit %d", code)
		}
	}
	// at most 8 ended ones of the identity were kept when the last one opened, and the last one ended since
	if n := server.ConsoleSessions(e.D.Server()); n > 9 {
		t.Fatalf("%d console sessions kept after 30 ended", n)
	}
	id, code := openConsole(t, e, tok, "cat")
	if code != 200 {
		t.Fatalf("open: %d", code)
	}
	viewer := openOutput(t, e.HTTP.URL, consolePath(id, "/output"), tok, "")
	line := strings.Repeat("x", 60<<10)
	for range 4 {
		if code, b := e.Raw("POST", consolePath(id, "/input"), tok, `{"data":"`+line+`"}`); code != 200 {
			t.Fatalf("input: %d %s", code, b)
		}
	}
	for got := 0; got < 4*len(line); {
		_, text, _ := viewer.next()
		got += len(text)
	}
	viewer.resp.Body.Close()
	_, _ = e.Raw("DELETE", consolePath(id, ""), tok, "")
	waitEnded(t, e, id, 5*time.Second)
	r := openOutput(t, e.HTTP.URL, consolePath(id, "/output"), tok, "0")
	defer r.resp.Body.Close()
	kept := 0
	for {
		_, text, exit := r.next()
		kept += len(text)
		if exit != -2 {
			break
		}
	}
	if kept > 16<<10 {
		t.Fatalf("an ended session nobody watches keeps %d bytes of output", kept)
	}
}

// The jail's exec slot is free when a client sees a console's exit: the next console on the jail opens at once.
func TestConsoleExecSlotIsFreeAtTheExit(t *testing.T) {
	e := consoleEnv(t, dtest.Options{KeepAlive: 50 * time.Millisecond, ConsoleGrace: time.Hour,
		Mutate: func(c *daemon.Config) { c.Limits.ExecSessionsPerJail = 1 }})
	tok := e.Token(api.PermAdmin)
	for i := range 20 {
		id, code := openConsole(t, e, tok, "sleep")
		if code != 200 {
			t.Fatalf("console %d after the exit of the one before: %d", i, code)
		}
		viewer := openOutput(t, e.HTTP.URL, consolePath(id, "/output"), tok, "")
		_, _ = e.Raw("DELETE", consolePath(id, ""), tok, "")
		for {
			if _, _, exit := viewer.next(); exit != -2 {
				break
			}
		}
		viewer.resp.Body.Close()
	}
}

// A console nobody watches checks its credential without using it: a closed browser's session is not kept alive by
// it and a token's last use does not move, while an expired session still ends it.
func TestUnwatchedConsoleDoesNotExtendItsCredential(t *testing.T) {
	var shift atomic.Int64
	e := consoleEnv(t, dtest.Options{KeepAlive: 50 * time.Millisecond, ConsoleGrace: time.Hour,
		Now: func() time.Time { return time.Now().Add(time.Duration(shift.Load())) }})
	c := ctxT(t)
	if _, err := e.Admin.Users().Create(c, api.UserCreate{Metadata: api.ObjectMeta{Name: "ann"}, Spec: api.UserSpec{Permission: api.PermAdmin, Global: true}, Password: goodPassword}); err != nil {
		t.Fatal(err)
	}
	hc := jarClient(t)
	if code, out := login(t, e, hc, "ann", goodPassword, ""); code != 200 {
		t.Fatalf("login: %d %v", code, out)
	}
	u, _ := url.Parse(e.HTTP.URL)
	var csrf string
	for _, ck := range hc.Jar.Cookies(u) {
		if ck.Name == "jailops_csrf" {
			csrf = ck.Value
		}
	}
	req, _ := http.NewRequest("POST", e.HTTP.URL+"/api/v1/jails/web/console?project="+dtest.SeedProject, strings.NewReader(`{"argv":["sleep"]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set("Origin", e.HTTP.URL)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("open: %d", resp.StatusCode)
	}
	tk, err := e.D.Service().CreateToken(sysCtx, api.Token{Metadata: api.ObjectMeta{Name: "unwatched"}, Spec: api.TokenSpec{Permission: api.PermOperator, Global: true}})
	if err != nil {
		t.Fatal(err)
	}
	if _, code := openConsole(t, e, tk.Secret, "sleep"); code != 200 {
		t.Fatalf("open: %d", code)
	}
	seen := func() (time.Time, time.Time) {
		l, err := e.D.Service().DB().Sessions.List(c)
		if err != nil || len(l) != 1 {
			t.Fatalf("%v %v", l, err)
		}
		k, err := e.D.Service().DB().Tokens.GetByHash(c, auth.HashToken(tk.Secret))
		if err != nil {
			t.Fatal(err)
		}
		return l[0].IdleExpires, k.LastUsedAt
	}
	idle, used := seen()
	time.Sleep(10 * 50 * time.Millisecond) // ten checks
	if idle2, used2 := seen(); !idle2.Equal(idle) || !used2.Equal(used) {
		t.Fatalf("checks without a viewer moved the session's idle expiry %s -> %s, the token's last use %s -> %s", idle, idle2, used, used2)
	}
	// the session runs out: the console of the closed browser ends
	shift.Store(int64(store.SessionIdleTimeout + time.Minute))
	for deadline := time.Now().Add(5 * time.Second); consoleAudits(t, e, "console ended: the credential is no longer valid") == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the console of an expired session is still running")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
