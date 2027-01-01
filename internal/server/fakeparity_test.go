package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"jailops.net/jailops/internal/auth"
	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/sdk"
	"jailops.net/jailops/sdk/api"
	"jailops.net/jailops/sdk/fake"
)

// The in-memory server that CLI and UI tests use enforces the same roles as
// the daemon: every route it serves has the role of the daemon's table.
func TestFakeRolesMatchTheDaemonTable(t *testing.T) {
	reg := auth.DefaultRegistry()
	perms := fake.RoutePerms()
	if len(perms) < 60 {
		t.Fatalf("the fake serves only %d routes", len(perms))
	}
	var keys []string
	for k := range perms {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		method, pattern, _ := strings.Cut(k, " ")
		ent, ok := reg.Lookup(method, pattern)
		if !ok {
			// The fake names path parameters its own way; compare by shape.
			ent, ok = reg.Match(method, concreteShape(pattern))
		}
		if !ok {
			t.Errorf("the fake serves %s, which the daemon does not", k)
			continue
		}
		if ent.Perm != perms[k] {
			t.Errorf("%s: the fake needs %s, the daemon %s", k, perms[k], ent.Perm)
		}
	}
}

func concreteShape(p string) string {
	for {
		i := strings.Index(p, "{")
		if i < 0 {
			return p
		}
		j := strings.Index(p[i:], "}")
		p = p[:i] + "x" + p[i+j+1:]
	}
}

// The fleet tests run against the fake, so a deletion the daemon refuses must be refused by the fake too: a policy stays
// while its project names it as mandatory, even for a global administrator; an administrator of the project alone is
// refused before that (forbidden), as for any change of a mandatory policy.
func TestFakeAndDaemonKeepAMandatoryPolicy(t *testing.T) {
	ctx := context.Background()
	connect := func(url, token string) *sdk.Client {
		c, err := sdk.Connect(ctx, sdk.Remote(url, sdk.WithRetries(0), sdk.WithToken(token)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	daemon := dtest.New(t, dtest.Options{})
	srv := fake.New(fake.WithToken("admin"), fake.WithIdentity("web-admin", fake.Identity{Permission: api.PermAdmin, Projects: []string{"web"}}))
	ts := httptest.NewServer(srv)
	t.Cleanup(func() { ts.Close(); srv.Close() })
	sides := map[string]struct {
		admin   *sdk.Client
		project func() *sdk.Client // an administrator of project web only
	}{
		"daemon": {daemon.Admin, func() *sdk.Client {
			tok, err := daemon.Admin.Tokens().Create(ctx, api.Token{Metadata: api.ObjectMeta{Name: "web-admin"},
				Spec: api.TokenSpec{Permission: api.PermAdmin, Projects: []string{"web"}}})
			if err != nil {
				t.Fatal(err)
			}
			return connect(daemon.HTTP.URL, tok.Secret)
		}},
		"fake": {connect(ts.URL, "admin"), func() *sdk.Client { return connect(ts.URL, "web-admin") }},
	}
	for side, sd := range sides {
		c := sd.admin
		if _, err := c.Projects().Create(ctx, api.Project{Metadata: api.ObjectMeta{Name: "web"}}); err != nil {
			t.Fatalf("%s: %v", side, err)
		}
		pols := c.Project("web").Firewall().Policies()
		if _, err := pols.Create(ctx, api.FirewallPolicy{Metadata: api.ObjectMeta{Name: "base"}}); err != nil {
			t.Fatalf("%s: %v", side, err)
		}
		setMandatory := func(names ...string) {
			t.Helper()
			p, err := c.Projects().Get(ctx, "web")
			if err != nil {
				t.Fatalf("%s: %v", side, err)
			}
			p.Spec.FirewallPolicies = names
			if _, err := c.Projects().Update(ctx, "web", p, ""); err != nil {
				t.Fatalf("%s: %v", side, err)
			}
		}
		setMandatory("base")
		if err := sd.project().Project("web").Firewall().Policies().Delete(ctx, "base"); !api.IsCode(err, api.CodeForbidden) {
			t.Errorf("%s: an administrator of the project alone deleted the mandatory policy or was refused otherwise: %v", side, err)
		}
		if err := pols.Delete(ctx, "base"); !api.IsCode(err, api.CodeBusy) {
			t.Errorf("%s: the mandatory policy of a project was deleted or refused otherwise: %v", side, err)
		}
		setMandatory()
		if err := pols.Delete(ctx, "base"); err != nil {
			t.Errorf("%s: a policy that is no longer mandatory stays: %v", side, err)
		}
	}
}

// A program tested against the fake must not be refused by a host for a request the fake took: the fake reads bodies
// with the daemon's strict decoder (api.CheckStrict) and runs the daemon's checks of every object (the name rule, the
// labels, the comment), so the same raw request gets the same error code from both.
func TestFakeRefusesTheRequestsTheDaemonRefuses(t *testing.T) {
	daemon := dtest.New(t, dtest.Options{})
	daemon.Seed()
	op, err := daemon.Admin.Jails().Create(context.Background(), dtest.WebJail("web"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := op.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv := fake.New(fake.WithToken("admin"))
	srv.SeedProject(api.Project{Metadata: api.ObjectMeta{Name: dtest.SeedProject}})
	srv.SeedJail(api.Jail{Metadata: api.ObjectMeta{Name: "web", Project: dtest.SeedProject}, Spec: dtest.WebJail("web").Spec})
	ts := httptest.NewServer(srv)
	t.Cleanup(func() { ts.Close(); srv.Close() })
	sides := []struct{ name, url, token string }{
		{"daemon", daemon.HTTP.URL, daemon.Token(api.PermAdmin)},
		{"fake", ts.URL, "admin"},
	}
	send := func(t *testing.T, url, token, method, path, body string) (int, api.Code) {
		t.Helper()
		req, err := http.NewRequest(method, url+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var r api.Response
		_ = json.NewDecoder(resp.Body).Decode(&r)
		if r.Error != nil {
			return resp.StatusCode, r.Error.Code
		}
		return resp.StatusCode, ""
	}
	labels := make([]string, api.MaxLabels+1)
	for i := range labels {
		labels[i] = fmt.Sprintf(`"k%d":"v"`, i)
	}
	cases := []struct{ what, method, path, body string }{
		{"a valid project", "POST", "/api/v1/projects", `{"metadata":{"name":"good"},"spec":{}}`},
		{"an unknown member", "POST", "/api/v1/projects", `{"metadata":{"name":"p1"},"spec":{"bogus":1}}`},
		{"a member with other cases", "POST", "/api/v1/projects", `{"Metadata":{"name":"p2"},"spec":{}}`},
		{"a member twice", "POST", "/api/v1/projects", `{"metadata":{"name":"p3","name":"p3"},"spec":{}}`},
		{"data after the value", "POST", "/api/v1/projects", `{"metadata":{"name":"p4"},"spec":{}} {}`},
		{"an underscore in a name", "POST", "/api/v1/projects", `{"metadata":{"name":"my_proj"},"spec":{}}`},
		{"a name that starts with a digit", "POST", "/api/v1/projects", `{"metadata":{"name":"1proj"},"spec":{}}`},
		{"a name of 100 characters", "POST", "/api/v1/projects", `{"metadata":{"name":"` + strings.Repeat("a", 100) + `"},"spec":{}}`},
		{"too many labels", "POST", "/api/v1/projects", `{"metadata":{"name":"p5","labels":{` + strings.Join(labels, ",") + `}},"spec":{}}`},
		{"ESC in a label value", "POST", "/api/v1/projects", `{"metadata":{"name":"p6","labels":{"k":"a\u001bb"}},"spec":{}}`},
		{"ESC in a comment", "POST", "/api/v1/projects", `{"metadata":{"name":"p7"},"spec":{"comment":"a\u001bb"}}`},
		{"an unknown member in a patch", "PATCH", "/api/v1/projects/good", `{"spec":{"bogus":1}}`},
		{"ESC in a patched comment", "PATCH", "/api/v1/projects/good", `{"spec":{"comment":"a\u001bb"}}`},
		{"a valid patch", "PATCH", "/api/v1/projects/good", `{"spec":{"comment":"the shop"}}`},
		{"a valid token", "POST", "/api/v1/tokens", `{"metadata":{"name":"t0"},"spec":{"permission":"readonly","global":true}}`},
		{"ESC in the comment of a token", "POST", "/api/v1/tokens", `{"metadata":{"name":"t1"},"spec":{"permission":"readonly","global":true,"comment":"a\u001bb"}}`},
		{"ESC in a label of a token", "POST", "/api/v1/tokens", `{"metadata":{"name":"t2","labels":{"k":"a\u001bb"}},"spec":{"permission":"readonly","global":true}}`},
		{"a valid user", "POST", "/api/v1/users", `{"metadata":{"name":"u0"},"spec":{"permission":"readonly","global":true}}`},
		{"ESC in the comment of a user", "POST", "/api/v1/users", `{"metadata":{"name":"u1"},"spec":{"permission":"readonly","global":true,"comment":"a\u001bb"}}`},
		{"too many labels of a user", "POST", "/api/v1/users", `{"metadata":{"name":"u2","labels":{` + strings.Join(labels, ",") + `}},"spec":{"permission":"readonly","global":true}}`},
		{"a valid snapshot", "POST", "/api/v1/jails/web/snapshots?project=" + dtest.SeedProject, `{"metadata":{"name":"mine"},"spec":{}}`},
		{"a snapshot name JailOps keeps for itself", "POST", "/api/v1/jails/web/snapshots?project=" + dtest.SeedProject, `{"metadata":{"name":"jo-mine"},"spec":{}}`},
	}
	for _, c := range cases {
		var got [2]api.Code
		var status [2]int
		for i, sd := range sides {
			status[i], got[i] = send(t, sd.url, sd.token, c.method, c.path, c.body)
		}
		if got[0] != got[1] {
			t.Errorf("%s: the daemon answers %d %q, the fake %d %q", c.what, status[0], got[0], status[1], got[1])
		}
		if strings.HasPrefix(c.what, "a valid") && got[0] != "" {
			t.Errorf("%s: refused: %q", c.what, got[0])
		}
		if !strings.HasPrefix(c.what, "a valid") && got[0] == "" {
			t.Errorf("%s: the daemon took it", c.what)
		}
	}
	// a merge patch keeps the text of its numbers: an integer beyond 2^53 reaches the object exact on both
	const big = "9007199254740993"
	for _, sd := range sides {
		if _, code := send(t, sd.url, sd.token, "PATCH", "/api/v1/projects/good", `{"spec":{"quotas":{"pids":`+big+`}}}`); code != "" {
			t.Fatalf("%s: a large number in a patch: %s", sd.name, code)
		}
		req, _ := http.NewRequest("GET", sd.url+"/api/v1/projects/good", nil)
		req.Header.Set("Authorization", "Bearer "+sd.token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		_, _ = io.Copy(&b, resp.Body)
		resp.Body.Close()
		if !strings.Contains(b.String(), `"pids":`+big) {
			t.Errorf("%s: the patched number lost its last digits: %s", sd.name, b.String())
		}
	}
}
