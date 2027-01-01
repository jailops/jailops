package server_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"jailops.net/jailops/internal/auth"
	"jailops.net/jailops/internal/daemon"
	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/service"
	"jailops.net/jailops/internal/state"
	"jailops.net/jailops/sdk"
	"jailops.net/jailops/sdk/api"
)

// fakeRemote is a host the test controls: it answers GET /api/v1 with the host uuid it is told to present and every
// other request with answer.
type fakeRemote struct {
	addr, fp string
	mu       sync.Mutex
	uuid     string
	answer   http.HandlerFunc
	hits     atomic.Int64
}

func (f *fakeRemote) present(uuid string) { f.mu.Lock(); f.uuid = uuid; f.mu.Unlock() }

func (f *fakeRemote) answerWith(h http.HandlerFunc) { f.mu.Lock(); f.answer = h; f.mu.Unlock() }

func newFakeRemote(t *testing.T) *fakeRemote {
	t.Helper()
	cert, _, _, err := auth.GenerateCertificate(auth.CertOptions{CommonName: "remote"})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRemote{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		uuid, answer := f.uuid, f.answer
		f.mu.Unlock()
		if r.URL.Path == "/api/v1" {
			b, _ := json.Marshal(api.ServerInfo{APIVersion: "1.0", HostUUID: uuid, Hostname: "remote", Version: "test", Role: api.RoleHost, Auth: "trusted"})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(api.Response{Type: api.ResponseSync, Status: "Success", StatusCode: 200, Metadata: b})
			return
		}
		f.hits.Add(1)
		if answer == nil {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"type":"sync","status":"Success","status_code":200,"metadata":{}}`)
			return
		}
		answer(w, r)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	f.addr, f.fp = strings.TrimPrefix(srv.URL, "https://"), auth.CertFingerprint(cert.Leaf)
	return f
}

func trustHub(t *testing.T, host, hub *dtest.Env, spec api.CertificateSpec) {
	t.Helper()
	sctx := service.WithActor(ctxT(t), service.Actor{Name: "t", Perm: api.PermAdmin, Global: true})
	spec.Fingerprint, spec.Kind = hub.D.Fingerprint(), "hub"
	if _, err := host.D.Service().CreateCertificate(sctx, api.Certificate{Metadata: api.ObjectMeta{Name: "hub"}, Spec: spec}); err != nil {
		t.Fatal(err)
	}
}

// A remote presents its own host uuid, so the hub keeps the one it learned over the pinned connection: a uuid that is
// another remote's name or identity is refused at registration, a name always means that remote, and a remote that
// presents another uuid later answers for nobody until the operator accepts the change.
func TestHubKeepsTheIdentityARemoteRegisteredWith(t *testing.T) {
	good := dtest.New(t, dtest.Options{Listen: true, Hostname: "zeta"})
	good.Seed()
	hub := dtest.New(t, dtest.Options{Listen: true, Hub: true, Hostname: "hub"})
	trustHub(t, good, hub, api.CertificateSpec{Permission: api.PermAdmin, Global: true})
	ctx := ctxT(t)
	fake := newFakeRemote(t)
	reg := func(name, addr, fp string) error {
		_, err := hub.Admin.Remotes().Create(ctx, api.Remote{Metadata: api.ObjectMeta{Name: name}, Spec: api.RemoteSpec{Address: addr, Fingerprint: fp}})
		return err
	}
	if err := reg("zeta", good.D.HTTPSAddr(), good.D.Fingerprint()); err != nil {
		t.Fatal(err)
	}
	fake.present("zeta")
	wantCode(t, reg("alpha", fake.addr, fake.fp), api.CodeInvalid)
	fake.present(good.D.Service().HostUUID())
	wantCode(t, reg("alpha", fake.addr, fake.fp), api.CodeAlreadyExists)
	fake.present(hub.D.Service().HostUUID())
	wantCode(t, reg("alpha", fake.addr, fake.fp), api.CodeAlreadyExists)
	if _, err := hub.Admin.Remotes().Create(ctx, api.Remote{Metadata: api.ObjectMeta{Name: "alpha"},
		Spec: api.RemoteSpec{Address: fake.addr, Fingerprint: fake.fp, HostUUID: state.NewUUID()}}); !api.IsCode(err, api.CodeInvalid) {
		t.Fatalf("a remote that presents another uuid than the one given was registered: %v", err)
	}

	first := state.NewUUID()
	fake.present(first)
	if err := reg("alpha", fake.addr, fake.fp); err != nil {
		t.Fatal(err)
	}
	if _, err := hub.Admin.Host("zeta").Networks().Get(ctx, "lan"); err != nil {
		t.Fatal(err)
	}
	if fake.hits.Load() != 0 {
		t.Fatal("a request for zeta reached another remote")
	}

	// the remote presents another uuid: it is offline and nothing is forwarded to it
	second := state.NewUUID()
	fake.present(second)
	hub.D.Service().ProbeRemotes(ctx)
	a, err := hub.Admin.Remotes().Get(ctx, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if a.Status.Online || a.Spec.HostUUID != first {
		t.Fatalf("a changed identity was taken: %+v", a)
	}
	_, err = hub.Admin.Host("alpha").Project(dtest.SeedProject).Networks().Get(ctx, "lan")
	if err == nil || !strings.Contains(err.Error(), "--host-uuid") || fake.hits.Load() != 0 {
		t.Fatalf("forwarded to a remote whose identity changed: %v (hits %d)", err, fake.hits.Load())
	}
	rep, _ := hub.Admin.Doctor(ctx)
	if !doctorSays(rep, "hub.remotes", api.DoctorWarn, "alpha") {
		t.Fatalf("the doctor does not name the remote: %+v", rep.Checks)
	}
	// the operator accepts the change
	a.Spec.HostUUID = second
	if _, err := hub.Admin.Remotes().Update(ctx, "alpha", a, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := hub.Admin.Host("alpha").Project(dtest.SeedProject).Networks().Get(ctx, "lan"); err != nil || fake.hits.Load() != 1 {
		t.Fatalf("after the change was accepted: %v (hits %d)", err, fake.hits.Load())
	}
	// an update that leaves the uuid out keeps it
	a.Spec.HostUUID, a.Spec.Comment = "", "edited"
	if a, err = hub.Admin.Remotes().Update(ctx, "alpha", a, ""); err != nil || a.Spec.HostUUID != second {
		t.Fatalf("%v %+v", err, a)
	}

	// an entry that has no uuid yet (the remote did not trust the hub when it was added) learns it at first contact
	fake.present("")
	if err := reg("beta", fake.addr, fake.fp); err != nil {
		t.Fatal(err)
	}
	third := state.NewUUID()
	fake.present(third)
	hub.D.Service().ProbeRemotes(ctx)
	if b, err := hub.Admin.Remotes().Get(ctx, "beta"); err != nil || b.Spec.HostUUID != third || !b.Status.Online {
		t.Fatalf("the uuid was not learned at first contact: %v %+v", err, b)
	}
}

func doctorSays(rep api.DoctorReport, name string, st api.DoctorStatus, text string) bool {
	for _, c := range rep.Checks {
		if c.Name == name && c.Status == st && strings.Contains(c.Message, text) {
			return true
		}
	}
	return false
}

func rawVia(t *testing.T, hub *dtest.Env, method, path string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(method, hub.HTTP.URL+path, nil)
	req.Header.Set("Authorization", "Bearer "+hub.Token(api.PermAdmin))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// What a remote answers reaches the hub's client as an API answer of the hub's origin: no cookie, no page, no redirect
// elsewhere, and the hub's own security headers.
func TestHubForwardsOnlyAPIAnswers(t *testing.T) {
	hub := dtest.New(t, dtest.Options{Listen: true, Hub: true, Hostname: "hub"})
	ctx := ctxT(t)
	fake := newFakeRemote(t)
	fake.present(state.NewUUID())
	if _, err := hub.Admin.Remotes().Create(ctx, api.Remote{Metadata: api.ObjectMeta{Name: "r"}, Spec: api.RemoteSpec{Address: fake.addr, Fingerprint: fake.fp}}); err != nil {
		t.Fatal(err)
	}
	check := func(resp *http.Response) string {
		t.Helper()
		b, _ := io.ReadAll(resp.Body)
		h := resp.Header
		if len(h.Values("Set-Cookie")) != 0 || h.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(h.Get("Content-Security-Policy"), "sandbox") ||
			len(h.Values("Content-Security-Policy")) != 1 || len(h.Values("X-Frame-Options")) != 1 {
			t.Fatalf("headers of a forwarded answer: %v", h)
		}
		return string(b)
	}
	fake.answerWith(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Add("Set-Cookie", "jailops_session=x; Path=/")
		w.Header().Set("Content-Security-Policy", "default-src *")
		w.Header().Set("X-Frame-Options", "ALLOWALL")
		w.Header().Set("Location", "https://elsewhere.example/x")
		w.WriteHeader(201)
		_, _ = io.WriteString(w, `{"type":"sync","status":"Success","status_code":201,"metadata":{}}`)
	})
	resp := rawVia(t, hub, "GET", "/api/v1/networks?host=r&project=p")
	if body := check(resp); resp.StatusCode != 201 || resp.Header.Get("Location") != "" || !strings.Contains(body, "Success") {
		t.Fatalf("%d %v %s", resp.StatusCode, resp.Header, body)
	}
	fake.answerWith(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Location", "/api/v1/operations/abc")
		w.WriteHeader(202)
		_, _ = io.WriteString(w, `{}`)
	})
	resp = rawVia(t, hub, "GET", "/api/v1/networks?host=r&project=p")
	if check(resp); resp.Header.Get("Location") != "/api/v1/operations/abc" {
		t.Fatalf("a path on the same site was dropped: %v", resp.Header)
	}
	fake.answerWith(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Add("Set-Cookie", "jailops_session=x; Path=/")
		_, _ = io.WriteString(w, "<html><script>alert(1)</script></html>")
	})
	resp = rawVia(t, hub, "GET", "/api/v1/networks?host=r&project=p")
	if body := check(resp); resp.StatusCode != http.StatusBadGateway || strings.Contains(body, "script") || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("a page was forwarded: %d %v %s", resp.StatusCode, resp.Header, body)
	}
}

// A download through the hub keeps what makes it a download.
func TestHubForwardsAnExport(t *testing.T) {
	_, hub := hubPair(t, api.CertificateSpec{Permission: api.PermAdmin, Global: true})
	ctx := ctxT(t)
	op, err := hub.Admin.Host("h1").Project("web").Jails().Create(ctx, dtest.WebJailOn("w", "lan-web"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := op.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := hub.Admin.Host("h1").Project("web").Jails().Export(ctx, "w", api.JailExportRequest{}, &b); err != nil || b.Len() == 0 {
		t.Fatalf("export through the hub: %v (%d bytes)", err, b.Len())
	}
	resp := rawVia(t, hub, "GET", "/api/v1/jails/w/export?host=h1&project=web")
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/vnd.jailops.export" ||
		!strings.HasPrefix(resp.Header.Get("Content-Disposition"), "attachment;") || resp.Trailer.Get("X-Jailops-Export") != "ok" {
		t.Fatalf("export headers through the hub: %d %v %v", resp.StatusCode, resp.Header, resp.Trailer)
	}
}

// The hub reaches a remote through the remote's own certificate, whatever the remote serves to everyone else: a
// certificate uploaded (or obtained with ACME, and renewed) on the remote does not cut the hub off.
func TestHubPinSurvivesTheRemotesServedCertificate(t *testing.T) {
	remote, hub := hubPair(t, api.CertificateSpec{Permission: api.PermAdmin, Global: true})
	ctx := ctxT(t)
	_, certPEM, keyPEM, err := auth.GenerateCertificate(auth.CertOptions{CommonName: "host1.example.org", DNSNames: []string{"host1.example.org"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := remote.Admin.HostSystem().Certificate().Upload(ctx, api.HostCertificateUpload{Certificate: string(certPEM), Key: string(keyPEM), Hostname: "host1.example.org"}); err != nil {
		t.Fatal(err)
	}
	if served, _ := remote.Admin.HostSystem().Certificate().Get(ctx); served.Current.Fingerprint == remote.D.Fingerprint() {
		t.Fatal("the remote still serves its own certificate")
	}
	hub.D.Service().ProbeRemotes(ctx)
	r, err := hub.Admin.Remotes().Get(ctx, "h1")
	if err != nil || !r.Status.Online {
		t.Fatalf("the probe does not reach the remote: %v %+v", err, r)
	}
	for _, err := range hub.Admin.Host("h1").Project("web").Jails().List(ctx) {
		if err != nil {
			t.Fatalf("forwarding after the remote's served certificate changed: %v", err)
		}
	}
}

// A host whose clock is behind the hub's by less than the documented bound takes forwarded requests; beyond it the
// refusal names the clocks and the hub's doctor names the host.
func TestHubForwardingToleratesClockSkew(t *testing.T) {
	for _, tc := range []struct {
		behind time.Duration
		ok     bool
	}{{50 * time.Second, true}, {-50 * time.Second, true}, {100 * time.Second, false}} {
		host := dtest.New(t, dtest.Options{Listen: true, Hostname: "host1", Now: func() time.Time { return time.Now().Add(-tc.behind) },
			Mutate: func(c *daemon.Config) { c.Limits.AuthFailureThreshold = 2 }})
		host.Seed()
		hub := dtest.New(t, dtest.Options{Listen: true, Hub: true, Hostname: "hub"})
		trustHub(t, host, hub, api.CertificateSpec{Permission: api.PermAdmin, Global: true})
		ctx := ctxT(t)
		if _, err := hub.Admin.Remotes().Create(ctx, api.Remote{Metadata: api.ObjectMeta{Name: "h1"}, Spec: api.RemoteSpec{Address: host.D.HTTPSAddr(), Fingerprint: host.D.Fingerprint()}}); err != nil {
			t.Fatal(err)
		}
		_, err := hub.Admin.Host("h1").Networks().Get(ctx, "lan")
		rep, _ := hub.Admin.Doctor(ctx)
		if tc.ok {
			if err != nil || !doctorSays(rep, "hub.remotes", api.DoctorOK, "") {
				t.Fatalf("host %v behind: %v %+v", tc.behind, err, rep.Checks)
			}
			continue
		}
		// a claim refused for the clocks is not a failed authentication: it never locks the hub out
		for range 4 {
			if _, err = hub.Admin.Host("h1").Networks().Get(ctx, "lan"); err == nil || !strings.Contains(err.Error(), "clock") {
				t.Fatalf("host %v behind: %v", tc.behind, err)
			}
		}
		if !doctorSays(rep, "hub.remotes", api.DoctorWarn, "clock") {
			t.Fatalf("the hub's doctor does not name the skew: %+v", rep.Checks)
		}
	}
}

// The hub's audit entry of a forwarded change says what the host answered.
func TestHubAuditsTheRemotesResult(t *testing.T) {
	_, hub := hubPair(t, api.CertificateSpec{Permission: api.PermAdmin, Projects: []string{"web"}})
	ctx := ctxT(t)
	// a caller of project web may act there through this hub; a global caller is more than the hub may claim
	del := func(c *sdk.Client, project string) error {
		_, err := c.Host("h1").Project(project).Jails().Delete(ctx, "ghost")
		return err
	}
	wantCode(t, del(hub.Scoped(api.PermAdmin, "web"), "web"), api.CodeNotFound)
	wantCode(t, del(hub.Admin, "db"), api.CodeForbidden)
	entries, err := hub.Global().Audit(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]api.AuditEntry{}
	for _, e := range entries {
		if e.Action == "DELETE /api/v1/jails/{name}" {
			got[e.Project] = e
		}
	}
	if e := got["web"]; e.Result != "error" || !strings.Contains(e.Detail, "not_found") {
		t.Fatalf("a refused forward is audited as %+v", e)
	}
	if e := got["db"]; e.Result != "denied" || !strings.Contains(e.Detail, "forbidden") {
		t.Fatalf("a forbidden forward is audited as %+v", e)
	}
}
