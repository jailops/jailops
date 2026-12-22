package server_test

import (
	"context"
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
// while its project names it as mandatory, even for a global administrator.
func TestFakeAndDaemonKeepAMandatoryPolicy(t *testing.T) {
	daemon := dtest.New(t, dtest.Options{})
	srv := fake.New(fake.WithToken("admin"))
	ts := httptest.NewServer(srv)
	t.Cleanup(func() { ts.Close(); srv.Close() })
	fc, err := sdk.Connect(context.Background(), sdk.Remote(ts.URL, sdk.WithRetries(0), sdk.WithToken("admin")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fc.Close() })
	for side, c := range map[string]*sdk.Client{"daemon": daemon.Admin, "fake": fc} {
		ctx := context.Background()
		if _, err := c.Projects().Create(ctx, api.Project{Metadata: api.ObjectMeta{Name: "web"}}); err != nil {
			t.Fatalf("%s: %v", side, err)
		}
		pols := c.Project("web").Firewall().Policies()
		if _, err := pols.Create(ctx, api.FirewallPolicy{Metadata: api.ObjectMeta{Name: "base"}}); err != nil {
			t.Fatalf("%s: %v", side, err)
		}
		p, err := c.Projects().Get(ctx, "web")
		if err != nil {
			t.Fatalf("%s: %v", side, err)
		}
		p.Spec.FirewallPolicies = []string{"base"}
		if _, err := c.Projects().Update(ctx, "web", p, ""); err != nil {
			t.Fatalf("%s: %v", side, err)
		}
		if err := pols.Delete(ctx, "base"); !api.IsCode(err, api.CodeBusy) {
			t.Errorf("%s: the mandatory policy of a project was deleted or refused otherwise: %v", side, err)
		}
		p, _ = c.Projects().Get(ctx, "web")
		p.Spec.FirewallPolicies = nil
		if _, err := c.Projects().Update(ctx, "web", p, ""); err != nil {
			t.Fatalf("%s: %v", side, err)
		}
		if err := pols.Delete(ctx, "base"); err != nil {
			t.Errorf("%s: a policy that is no longer mandatory stays: %v", side, err)
		}
	}
}
