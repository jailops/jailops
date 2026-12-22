package fake_test

import (
	"context"
	"errors"
	"maps"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"jailops.net/jailops/sdk"
	"jailops.net/jailops/sdk/api"
	"jailops.net/jailops/sdk/fake"
)

func TestFakeConfigAndProfiles(t *testing.T) {
	s := fake.New()
	defer s.Close()
	webProject(s)
	s.SeedImage(api.Image{Metadata: api.ObjectMeta{Name: "img"}})
	c, err := sdk.Connect(context.Background(), sdk.Remote(serve(t, s)), sdk.WithProject("web"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	keys, err := c.ConfigKeys(ctx)
	if err != nil || len(keys) < 20 {
		t.Fatalf("%v %d", err, len(keys))
	}
	if _, err := c.Profiles().Create(ctx, api.Profile{Metadata: api.ObjectMeta{Name: "big"}, Spec: api.ProfileSpec{Config: map[string]string{"resources.memory": "8G", "resources.cpu": "4"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Profiles().Create(ctx, api.Profile{Metadata: api.ObjectMeta{Name: "bad"}, Spec: api.ProfileSpec{Config: map[string]string{"hostname": "x"}}}); !api.IsCode(err, api.CodeInvalid) {
		t.Fatalf("hostname in a profile: %v", err)
	}
	op, err := c.Jails().Create(ctx, sdk.NewJail("web", api.JailSpec{Image: "img", Profiles: []string{"big"}, Resources: api.Resources{CPU: 2}, Storage: "default", Network: []api.NetworkAttach{{Network: "lan"}}}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := op.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	ex, err := c.Jails().Expanded(ctx, "web")
	if err != nil || ex.Jail.Spec.Resources.Memory != "8G" || ex.Jail.Spec.Resources.CPU != 2 || ex.Sources["resources.memory"] != "big" || ex.Sources["resources.cpu"] != "jail" {
		t.Fatalf("%v %+v", err, ex)
	}
	cop, err := c.Jails().Config(ctx, "web", map[string]string{"resources.memory": "1G", "boot.priority": "3"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	res, err := cop.Wait(ctx)
	if err != nil || res.Spec.Resources.Memory != "1G" || res.Spec.Boot.Priority != 3 || len(res.RestartRequired) != 1 || res.RestartRequired[0] != "resources.memory" {
		t.Fatalf("%v %+v", err, res)
	}
	// A profile can supply the network and the storage; without them a jail is refused, and nothing is defaulted.
	if _, err := c.Jails().Create(ctx, sdk.NewJail("bare", api.JailSpec{Image: "img", Storage: "default"})); !api.IsCode(err, api.CodeInvalid) || !strings.Contains(err.Error(), "a jail needs a network") {
		t.Fatalf("a jail without a network: %v", err)
	}
	if _, err := c.Jails().Create(ctx, sdk.NewJail("bare", api.JailSpec{Image: "img", Network: []api.NetworkAttach{{Network: "lan"}}})); !api.IsCode(err, api.CodeInvalid) || !strings.Contains(err.Error(), "a jail needs a storage") {
		t.Fatalf("a jail without a storage: %v", err)
	}
	if _, err := c.Profiles().Create(ctx, api.Profile{Metadata: api.ObjectMeta{Name: "placed"}, Spec: api.ProfileSpec{Config: map[string]string{"network.eth0.network": "lan", "storage": "default"}}}); err != nil {
		t.Fatal(err)
	}
	pop, err := c.Jails().Create(ctx, sdk.NewJail("viaprofile", api.JailSpec{Image: "img", Profiles: []string{"placed"}}))
	if err != nil {
		t.Fatalf("network and storage from a profile: %v", err)
	}
	if _, err := pop.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Profiles().Delete(ctx, "big"); !api.IsCode(err, api.CodeBusy) {
		t.Fatalf("a used profile was deleted: %v", err)
	}
	cop, _ = c.Jails().Config(ctx, "web", map[string]string{"limits.ram": "1"}, nil, false)
	if cop != nil {
		if _, err := cop.Wait(ctx); !api.IsCode(err, api.CodeInvalid) {
			t.Fatal(err)
		}
	}
}

func serve(t *testing.T, s *fake.Server) string {
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	return ts.URL
}

// The fake checks the references to firewall policies as the daemon does: a host-level profile holds a policy only in a
// project where a jail uses it, a refusal names who holds it in its detail, a profile names a policy once, an edit of a
// host-level profile is checked for the jails that use it, and a change of a jail is checked in its operation.
func TestFakePolicyReferences(t *testing.T) {
	s := fake.New()
	defer s.Close()
	webProject(s)
	shopSpec := api.ProjectSpec{Networks: []api.ProjectNetwork{{Network: "lan"}}, Storage: []api.ProjectStorage{{Storage: "default"}}}
	s.SeedProject(api.Project{Metadata: api.ObjectMeta{Name: "shop"}, Spec: shopSpec})
	s.SeedImage(api.Image{Metadata: api.ObjectMeta{Name: "img"}})
	ctx := context.Background()
	c, err := sdk.Connect(ctx, sdk.Remote(serve(t, s)), sdk.WithProject("web"))
	if err != nil {
		t.Fatal(err)
	}
	shop, host := c.Project("shop"), c.Project(api.HostProfileProject)
	for _, pc := range []*sdk.Client{c, shop} {
		for _, n := range []string{"ssh", "extra"} {
			if _, err := pc.Firewall().Policies().Create(ctx, api.FirewallPolicy{Metadata: api.ObjectMeta{Name: n}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	corp := api.Profile{Metadata: api.ObjectMeta{Name: "corp"}, Spec: api.ProfileSpec{Config: map[string]string{"firewall.policies": "extra"}}}
	if _, err := host.Profiles().Create(ctx, corp); err != nil {
		t.Fatal(err)
	}
	mkJail := func(name string, spec api.JailSpec) {
		t.Helper()
		spec.Image, spec.Storage, spec.Network = "img", "default", []api.NetworkAttach{{Network: "lan"}}
		op, err := c.Jails().Create(ctx, sdk.NewJail(name, spec))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := op.Wait(ctx); err != nil {
			t.Fatal(err)
		}
	}
	mkJail("mail", api.JailSpec{Profiles: []string{"corp"}})
	if err := shop.Firewall().Policies().Delete(ctx, "extra"); err != nil {
		t.Fatalf("a project where no jail uses the host-level profile: %v", err)
	}
	var ae *api.Error
	err = c.Firewall().Policies().Delete(ctx, "extra")
	if errors.As(err, &ae) {
		delete(ae.Detail, "request_id")
	}
	if ae == nil || ae.Code != api.CodeBusy || !maps.Equal(ae.Detail, map[string]string{"jails": "mail", "host_profiles": "corp"}) || !strings.Contains(ae.Hint, "jailops profile edit corp --project host") {
		t.Fatalf("where a jail uses it: %v %q", err, ae.Detail)
	}
	if pol, err := c.Firewall().Policies().Get(ctx, "extra"); err != nil || !slices.Equal(pol.Status.UsedBy, []string{"mail"}) {
		t.Fatalf("used by: %v %q", err, pol.Status.UsedBy)
	}
	if _, err := c.Profiles().Create(ctx, api.Profile{Metadata: api.ObjectMeta{Name: "twice"}, Spec: api.ProfileSpec{Config: map[string]string{"firewall.policies": "ssh,ssh"}}}); !api.IsCode(err, api.CodeInvalid) {
		t.Fatalf("a policy twice: %v", err)
	}
	corp.Spec.Config["firewall.policies"] = "nosuch"
	if _, err := host.Profiles().Update(ctx, "corp", corp, ""); !api.IsCode(err, api.CodeNotFound) || !strings.Contains(err.Error(), `jail "web/mail" would no longer be rendered`) || !strings.Contains(err.Error(), "--project host") {
		t.Fatalf("a host-level profile edit: %v", err)
	}
	// an edit of a later profile that uncovers the list of an earlier one checks that list
	if _, err := host.Profiles().Create(ctx, api.Profile{Metadata: api.ObjectMeta{Name: "wide"}, Spec: api.ProfileSpec{Config: map[string]string{"firewall.policies": "nosuch"}}}); err != nil {
		t.Fatal(err)
	}
	over := api.Profile{Metadata: api.ObjectMeta{Name: "over"}, Spec: api.ProfileSpec{Config: map[string]string{"firewall.policies": "ssh"}}}
	if _, err := c.Profiles().Create(ctx, over); err != nil {
		t.Fatal(err)
	}
	mkJail("pair", api.JailSpec{Profiles: []string{"wide", "over"}})
	over.Spec.Config = map[string]string{"resources.memory": "1G"}
	if _, err := c.Profiles().Update(ctx, "over", over, ""); !api.IsCode(err, api.CodeNotFound) || !strings.Contains(err.Error(), `"nosuch" of profile wide`) {
		t.Fatalf("an uncovered list: %v", err)
	}
	// a jail stored with two mandatory policies of its own: the change is refused in its operation, with one command
	mkJail("web", api.JailSpec{Firewall: api.FirewallAttach{Policies: []string{"ssh", "extra", "mon"}}})
	webSpec := api.ProjectSpec{Networks: shopSpec.Networks, Storage: shopSpec.Storage, FirewallPolicies: []string{"ssh", "extra"}}
	s.SeedProject(api.Project{Metadata: api.ObjectMeta{Name: "web"}, Spec: webSpec})
	for _, ch := range []api.ConfigChange{{Add: map[string]string{"firewall.tags": "x"}}, {Remove: map[string]string{"firewall.policies": "ssh"}}} {
		op, err := c.Jails().ChangeConfig(ctx, "web", ch, false)
		if err != nil {
			t.Fatalf("refused before the operation: %v", err)
		}
		if _, err := op.Wait(ctx); !errors.As(err, &ae) || !strings.Contains(ae.Hint, "jailops config set web firewall.policies mon") {
			t.Fatalf("%+v in the operation: %v", ch, err)
		}
	}
}
