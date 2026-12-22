package apply

import (
	"bytes"
	"context"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"jailops.net/jailops/internal/fleet/config"
	"jailops.net/jailops/internal/fleet/model"
	"jailops.net/jailops/internal/fleet/plan"
	"jailops.net/jailops/sdk"
	"jailops.net/jailops/sdk/api"
	"jailops.net/jailops/sdk/fake"
)

const fleetID = "f1"

// connector hands out SDK clients of fake servers by host name.
type connector struct {
	t     *testing.T
	hosts map[string]*httptest.Server
}

func (c *connector) Connect(ctx context.Context, h *config.Host) (*sdk.Client, error) {
	ts, ok := c.hosts[h.Name]
	if !ok {
		return nil, context.DeadlineExceeded
	}
	return sdk.Connect(ctx, sdk.Remote(ts.URL), sdk.WithBackoff(time.Millisecond, 5*time.Millisecond))
}
func (c *connector) Close() {}

func session(t *testing.T, hosts ...string) (*plan.Session, map[string]*fake.Server) {
	t.Helper()
	f := &config.Fleet{Meta: model.Meta{ID: fleetID}, Hosts: map[string]*config.Host{}}
	conn := &connector{t: t, hosts: map[string]*httptest.Server{}}
	servers := map[string]*fake.Server{}
	for _, h := range hosts {
		f.Hosts[h] = &config.Host{Name: h}
		if h == "down" {
			continue // no server: connecting fails
		}
		srv := fake.New()
		ts := httptest.NewServer(srv)
		t.Cleanup(func() { ts.Close(); srv.Close() })
		conn.hosts[h] = ts
		servers[h] = srv
	}
	return plan.NewSession(f, conn, nil), servers
}

func netItem(host, name string, a plan.Action) plan.Item {
	return plan.Item{Host: host, Kind: api.KindNetwork, Name: name, Action: a,
		Spec: api.NetworkSpec{IPv4: &api.IPv4Net{Subnet: "10.9.0.0/24", Gateway: "10.9.0.1", Range: "10.9.0.10-10.9.0.20"}},
		Meta: api.ObjectMeta{Name: name, ManagedBy: "sync:" + fleetID}}
}

func TestCheckRefusesUnsafePlans(t *testing.T) {
	ok := &plan.Plan{FleetID: fleetID, Hosts: []string{"a"}, Items: []plan.Item{netItem("a", "n", plan.ActionCreate)}}
	if err := Check(ok, Options{}); err != nil {
		t.Fatal(err)
	}
	withErr := &plan.Plan{Items: []plan.Item{{Host: "a", Kind: api.KindNetwork, Name: "n", Action: plan.ActionError, Details: []string{"secret missing"}}}}
	if err := Check(withErr, Options{Force: true}); err == nil || !strings.Contains(err.Error(), "secret missing") {
		t.Fatalf("a plan with an error was accepted: %v", err)
	}
	hostErr := &plan.Plan{Errors: []plan.HostError{{Host: "a", Err: context.DeadlineExceeded}}}
	if err := Check(hostErr, Options{}); err == nil {
		t.Fatal("a plan with an unreachable host was accepted")
	}
	refuse := &plan.Plan{Items: []plan.Item{{Host: "a", Kind: api.KindNetwork, Name: "n", Action: plan.ActionRefuse, Details: []string{"owned by hand"}}}}
	if err := Check(refuse, Options{Force: true}); err == nil || !strings.Contains(err.Error(), "does not own") {
		t.Fatalf("an ownership refusal was overridden by --force: %v", err)
	}
	danger := netItem("a", "n", plan.ActionUpdate)
	danger.Dangers = []string{"changes the subnet"}
	dp := &plan.Plan{Items: []plan.Item{danger}}
	if err := Check(dp, Options{}); err == nil || !strings.Contains(err.Error(), "subnet") {
		t.Fatalf("a dangerous change needs --force: %v", err)
	}
	if err := Check(dp, Options{Force: true}); err != nil {
		t.Fatal(err)
	}
	// a delete that is not executed is not dangerous
	del := netItem("a", "n", plan.ActionDelete)
	del.Dangers = []string{"destroys data"}
	delp := &plan.Plan{Items: []plan.Item{del}}
	if err := Check(delp, Options{Prune: false}); err != nil {
		t.Fatalf("an unexecuted delete was refused: %v", err)
	}
	if err := Check(delp, Options{Prune: true}); err == nil {
		t.Fatal("a pruned dangerous delete needs --force")
	}
}

func TestRunCreatesAndStopsAHostAtItsFirstFailure(t *testing.T) {
	s, srvs := session(t, "a", "down")
	p := &plan.Plan{FleetID: fleetID, Hosts: []string{"a", "down"}, Items: []plan.Item{
		netItem("a", "n1", plan.ActionCreate),
		netItem("a", "n2", plan.ActionCreate),
		netItem("down", "n3", plan.ActionCreate),
		netItem("down", "n4", plan.ActionCreate),
		{Host: "a", Kind: api.KindNetwork, Name: "unrelated", Action: plan.ActionUnmanaged},
	}}
	var out bytes.Buffer
	res, err := Run(context.Background(), s, p, Options{Out: &out})
	if err == nil {
		t.Fatal("an unreachable host must fail the apply")
	}
	if len(res.Failed()) != 1 || res.Failed()[0].Item.Name != "n3" {
		t.Fatalf("failed: %+v", res.Failed())
	}
	status := map[string]string{}
	for _, o := range res.Outcomes {
		status[o.Item.Name] = o.Status
	}
	want := map[string]string{"n1": "ok", "n2": "ok", "n3": "failed", "n4": "skipped"}
	for k, v := range want {
		if status[k] != v {
			t.Errorf("%s: %q, want %q (%v)", k, status[k], v, status)
		}
	}
	if _, ok := status["unrelated"]; ok {
		t.Error("an unmanaged object was touched")
	}
	// the other host went on and the objects carry the ownership marker
	c, _ := s.Client(context.Background(), "a")
	n, err := c.Networks().Get(context.Background(), "n1")
	if err != nil || n.Metadata.ManagedBy != "sync:"+fleetID {
		t.Fatalf("%v %+v", err, n.Metadata)
	}
	_ = srvs
	if !strings.Contains(out.String(), "failed") || !strings.Contains(out.String(), "skipped") {
		t.Errorf("progress output: %q", out.String())
	}
}

func TestRunDeleteNeedsPruneAndOwnership(t *testing.T) {
	ctx := context.Background()
	s, srvs := session(t, "a")
	srvs["a"].SeedNetwork(api.Network{Metadata: api.ObjectMeta{Name: "mine", ManagedBy: "sync:" + fleetID},
		Spec: api.NetworkSpec{IPv4: &api.IPv4Net{Subnet: "10.9.1.0/24", Gateway: "10.9.1.1", Range: "10.9.1.10-10.9.1.20"}}})
	srvs["a"].SeedNetwork(api.Network{Metadata: api.ObjectMeta{Name: "theirs", ManagedBy: "sync:other"},
		Spec: api.NetworkSpec{IPv4: &api.IPv4Net{Subnet: "10.9.2.0/24", Gateway: "10.9.2.1", Range: "10.9.2.10-10.9.2.20"}}})
	p := &plan.Plan{FleetID: fleetID, Hosts: []string{"a"}, Items: []plan.Item{
		netItem("a", "mine", plan.ActionDelete),
	}}
	res, err := Run(ctx, s, p, Options{})
	if err != nil || res.Outcomes[0].Status != "skipped" {
		t.Fatalf("without --prune: %v %+v", err, res.Outcomes)
	}
	c, _ := s.Client(ctx, "a")
	if _, err := c.Networks().Get(ctx, "mine"); err != nil {
		t.Fatal("deleted without --prune")
	}
	// ownership is re-read right before the write: a plan made when the object
	// was ours must not delete it once somebody else owns it
	p = &plan.Plan{FleetID: fleetID, Hosts: []string{"a"}, Items: []plan.Item{netItem("a", "theirs", plan.ActionDelete)}}
	res, err = Run(ctx, s, p, Options{Prune: true})
	if err == nil || res.Outcomes[0].Status != "failed" || !strings.Contains(res.Outcomes[0].Err.Error(), "ownership changed") {
		t.Fatalf("a foreign object was deleted: %v %+v", err, res.Outcomes)
	}
	if _, err := c.Networks().Get(ctx, "theirs"); err != nil {
		t.Fatal("the foreign object is gone")
	}
	p = &plan.Plan{FleetID: fleetID, Hosts: []string{"a"}, Items: []plan.Item{netItem("a", "mine", plan.ActionDelete)}}
	if _, err := Run(ctx, s, p, Options{Prune: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Networks().Get(ctx, "mine"); !api.IsCode(err, api.CodeNotFound) {
		t.Fatalf("prune did not delete: %v", err)
	}
}

func TestRunStopsOnCancelledContextAndRefusedPlan(t *testing.T) {
	s, _ := session(t, "a")
	p := &plan.Plan{FleetID: fleetID, Hosts: []string{"a"}, Items: []plan.Item{netItem("a", "n", plan.ActionCreate)}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, s, p, Options{}); err == nil {
		t.Fatal("a cancelled context still applied")
	}
	bad := &plan.Plan{Items: []plan.Item{{Host: "a", Action: plan.ActionRefuse}}}
	res, err := Run(context.Background(), s, bad, Options{})
	if err == nil || len(res.Outcomes) != 0 {
		t.Fatalf("a refused plan ran: %v %+v", err, res)
	}
}

// A plan is made for one incarnation and one revision of an object. An object created again under the same name (new
// UUID, generation 1 again) or changed since is not touched: the item fails and asks for a new plan.
func TestRunRefusesAnObjectThatWasReplacedOrChangedSincePlanning(t *testing.T) {
	ctx := context.Background()
	s, srvs := session(t, "a")
	srvs["a"].SeedNetwork(api.Network{Metadata: api.ObjectMeta{Name: "mine", ManagedBy: "sync:" + fleetID},
		Spec: api.NetworkSpec{IPv4: &api.IPv4Net{Subnet: "10.9.1.0/24", Gateway: "10.9.1.1", Range: "10.9.1.10-10.9.1.20"}}})
	c, _ := s.Client(ctx, "a")
	live, err := c.Networks().Get(ctx, "mine")
	if err != nil {
		t.Fatal(err)
	}
	item := netItem("a", "mine", plan.ActionDelete)
	item.LiveUUID, item.LiveGeneration = "00000000-0000-4000-8000-000000000001", live.Metadata.Generation
	p := &plan.Plan{FleetID: fleetID, Hosts: []string{"a"}, Items: []plan.Item{item}}
	res, err := Run(ctx, s, p, Options{Prune: true})
	if err == nil || res.Outcomes[0].Status != "failed" || !strings.Contains(res.Outcomes[0].Err.Error(), "created again since the plan") {
		t.Fatalf("a replaced object was deleted: %v %+v", err, res.Outcomes)
	}
	if _, err := c.Networks().Get(ctx, "mine"); err != nil {
		t.Fatal("the replacing object is gone")
	}
	item.LiveUUID, item.LiveGeneration = live.Metadata.UUID, live.Metadata.Generation+5
	p = &plan.Plan{FleetID: fleetID, Hosts: []string{"a"}, Items: []plan.Item{item}}
	res, err = Run(ctx, s, p, Options{Prune: true})
	if err == nil || !strings.Contains(res.Outcomes[0].Err.Error(), "changed since the plan") {
		t.Fatalf("an object of another revision was deleted: %v %+v", err, res.Outcomes)
	}
	// the incarnation and revision the plan saw: deleted
	item.LiveUUID, item.LiveGeneration = live.Metadata.UUID, live.Metadata.Generation
	p = &plan.Plan{FleetID: fleetID, Hosts: []string{"a"}, Items: []plan.Item{item}}
	if _, err := Run(ctx, s, p, Options{Prune: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Networks().Get(ctx, "mine"); !api.IsCode(err, api.CodeNotFound) {
		t.Fatalf("the planned object is still there: %v", err)
	}
}

// A host that answers with another identity than the one the plan was made for is not touched.
func TestRunRefusesAHostWithAnotherIdentity(t *testing.T) {
	ctx := context.Background()
	s, _ := session(t, "a")
	p := &plan.Plan{FleetID: fleetID, Hosts: []string{"a"}, HostUUIDs: map[string]string{"a": "00000000-0000-4000-8000-0000000000aa"},
		Items: []plan.Item{netItem("a", "n", plan.ActionCreate)}}
	res, err := Run(ctx, s, p, Options{})
	if err == nil || res.Outcomes[0].Status != "failed" || !strings.Contains(res.Outcomes[0].Err.Error(), "answers with identity") {
		t.Fatalf("a host with another identity was changed: %v %+v", err, res.Outcomes)
	}
	c, _ := s.Client(ctx, "a")
	if _, err := c.Networks().Get(ctx, "n"); !api.IsCode(err, api.CodeNotFound) {
		t.Fatalf("the network was created: %v", err)
	}
}

// A backup policy on a host without a backup key is refused; nothing depends on a policy, so the host's later
// objects are still made, the policy is reported as failed with the hint and the apply fails.
func TestRunGoesOnAfterAPolicyAHostWithoutBackupKeyRefuses(t *testing.T) {
	s, srvs := session(t, "a")
	srvs["a"].SeedProject(api.Project{Metadata: api.ObjectMeta{Name: "p"}})
	me := api.ObjectMeta{ManagedBy: "sync:" + fleetID}
	target, policy := me, me
	target.Name, policy.Name, policy.Project = "vault", "nightly", "p"
	p := &plan.Plan{FleetID: fleetID, Hosts: []string{"a"}, Items: []plan.Item{
		{Host: "a", Kind: api.KindBackupTarget, Name: "vault", Action: plan.ActionCreate, Meta: target,
			Spec: api.BackupTargetSpec{Kind: "node", Address: "https://backup.example.test:8444", Fingerprint: strings.Repeat("ab", 32)}},
		{Host: "a", Kind: api.KindBackupPolicy, Project: "p", Name: "nightly", Action: plan.ActionCreate, Meta: policy,
			Spec: api.BackupPolicySpec{Selector: map[string]string{"backup": "nightly"}, Targets: []string{"vault"}, Schedule: "17 2 * * *"}},
		netItem("a", "after", plan.ActionCreate),
	}}
	var out bytes.Buffer
	res, err := Run(context.Background(), s, p, Options{Out: &out})
	if err == nil || !strings.Contains(err.Error(), "backup key create") {
		t.Fatalf("the refused policy must fail the apply with the hint: %v", err)
	}
	status := map[string]string{}
	for _, o := range res.Outcomes {
		status[o.Item.Name] = o.Status
	}
	if status["vault"] != "ok" || status["nightly"] != "failed" || status["after"] != "ok" {
		t.Fatalf("outcomes: %v\n%s", status, out.String())
	}
	if f := res.Failed(); len(f) != 1 || !f[0].Contained {
		t.Fatalf("failed: %+v", f)
	}
	if !strings.Contains(out.String(), "the host goes on") {
		t.Errorf("progress output: %q", out.String())
	}
}

// Only a refusal of the object (invalid, unsupported) is contained. A host that fails inside, cannot be reached or refuses
// the credential stops at its first failure, so the objects after it are not tried against it and a second backup policy
// does not wait out the retries of the first.
func TestRunStopsAfterAHostWideFailureOfABackupPolicy(t *testing.T) {
	for _, code := range []api.Code{api.CodeInternal, api.CodeForbidden, api.CodeUnauthorized, api.CodeBusy} {
		t.Run(string(code), func(t *testing.T) {
			s, srvs := session(t, "a")
			srvs["a"].SeedProject(api.Project{Metadata: api.ObjectMeta{Name: "p"}})
			srvs["a"].SeedBackupKey()
			srvs["a"].FailRequests("POST", "/api/v1/backup-policies", &api.Error{Code: code, Message: "the host failed"}, -1)
			me := api.ObjectMeta{ManagedBy: "sync:" + fleetID}
			target, policy := me, me
			target.Name, policy.Name, policy.Project = "vault", "nightly", "p"
			p := &plan.Plan{FleetID: fleetID, Hosts: []string{"a"}, Items: []plan.Item{
				{Host: "a", Kind: api.KindBackupTarget, Name: "vault", Action: plan.ActionCreate, Meta: target,
					Spec: api.BackupTargetSpec{Kind: "node", Address: "https://backup.example.test:8444", Fingerprint: strings.Repeat("ab", 32)}},
				{Host: "a", Kind: api.KindBackupPolicy, Project: "p", Name: "nightly", Action: plan.ActionCreate, Meta: policy,
					Spec: api.BackupPolicySpec{Selector: map[string]string{"backup": "nightly"}, Targets: []string{"vault"}, Schedule: "17 2 * * *"}},
				netItem("a", "after", plan.ActionCreate),
			}}
			res, err := Run(context.Background(), s, p, Options{Out: io.Discard})
			if err == nil {
				t.Fatal("the failure was not reported")
			}
			status := map[string]string{}
			for _, o := range res.Outcomes {
				status[o.Item.Name] = o.Status
			}
			if status["nightly"] != "failed" || status["after"] != "skipped" {
				t.Fatalf("a %s failure of the policy must stop the host: %v", code, status)
			}
			if f := res.Failed(); len(f) != 1 || f[0].Contained {
				t.Fatalf("failed: %+v", f)
			}
		})
	}
}

// mandatorySetup makes project web, owned by the fleet, with the owned policies it names as mandatory, and the items a
// plan that prunes them all makes: each policy's delete with Unmandate, then the project's delete.
func mandatorySetup(t *testing.T, policies ...string) (*plan.Session, *sdk.Client, []plan.Item) {
	t.Helper()
	ctx := context.Background()
	s, _ := session(t, "a")
	c, err := s.Client(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	me := "sync:" + fleetID
	if _, err := c.Projects().Create(ctx, api.Project{Metadata: api.ObjectMeta{Name: "web", ManagedBy: me}}); err != nil {
		t.Fatal(err)
	}
	var items []plan.Item
	for _, n := range policies {
		pol, err := c.Project("web").Firewall().Policies().Create(ctx, api.FirewallPolicy{Metadata: api.ObjectMeta{Name: n, ManagedBy: me}})
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, plan.Item{Host: "a", Kind: api.KindFirewallPolicy, Project: "web", Name: n, Action: plan.ActionDelete,
			Unmandate: true, LiveUUID: pol.Metadata.UUID, LiveGeneration: pol.Metadata.Generation})
	}
	p, err := c.Projects().Get(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	p.Spec.FirewallPolicies = policies
	if p, err = c.Projects().Update(ctx, "web", p, ""); err != nil {
		t.Fatal(err)
	}
	items = append(items, plan.Item{Host: "a", Kind: api.KindProject, Name: "web", Action: plan.ActionDelete,
		LiveUUID: p.Metadata.UUID, LiveGeneration: p.Metadata.Generation})
	return s, c, items
}

// Every mandatory policy of a pruned project is taken out of its list in a write of its own, reported as an outcome, and
// the project's delete still checks the generation: the one the plan saw, raised by those writes.
func TestRunUnmandatesEveryPolicyOfAPrunedProject(t *testing.T) {
	ctx := context.Background()
	s, c, items := mandatorySetup(t, "base", "extra")
	res, err := Run(ctx, s, &plan.Plan{FleetID: fleetID, Hosts: []string{"a"}, Items: items}, Options{Prune: true})
	if err != nil {
		t.Fatalf("%v %+v", err, res.Outcomes)
	}
	var got []string
	for _, o := range res.Outcomes {
		got = append(got, o.Status+" "+o.Item.Ref()+" "+string(o.Item.Action))
	}
	want := []string{"ok Project/web update", "ok FirewallPolicy/web/base delete", "ok Project/web update",
		"ok FirewallPolicy/web/extra delete", "ok Project/web delete"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("outcomes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if _, err := c.Projects().Get(ctx, "web"); !api.IsCode(err, api.CodeNotFound) {
		t.Fatalf("the project is still there: %v", err)
	}
}

// A project changed or taken over since the plan was made keeps its mandatory policy: nothing is written.
func TestRunUnmandatesOnlyThePlannedProject(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(p *api.Project){
		"changed":    func(p *api.Project) { p.Metadata.Labels = map[string]string{"team": "web"}; p.Spec.Comment = "changed" },
		"taken over": func(p *api.Project) { p.Metadata.ManagedBy = "sync:other" },
	} {
		s, c, items := mandatorySetup(t, "base")
		p, err := c.Projects().Get(ctx, "web")
		if err != nil {
			t.Fatal(err)
		}
		change(&p)
		if _, err := c.Projects().Update(ctx, "web", p, ""); err != nil {
			t.Fatal(err)
		}
		res, err := Run(ctx, s, &plan.Plan{FleetID: fleetID, Hosts: []string{"a"}, Items: items}, Options{Prune: true})
		if err == nil || len(res.Outcomes) == 0 || res.Outcomes[0].Item.Kind != api.KindProject || res.Outcomes[0].Status != "failed" {
			t.Fatalf("%s: %v %+v", name, err, res.Outcomes)
		}
		if msg := res.Outcomes[0].Err.Error(); !strings.Contains(msg, "since the plan") && !strings.Contains(msg, "since planning") {
			t.Errorf("%s: %v", name, msg)
		}
		after, err := c.Projects().Get(ctx, "web")
		if err != nil || len(after.Spec.FirewallPolicies) != 1 {
			t.Errorf("%s: the project lost its mandatory policy: %+v %v", name, after.Spec, err)
		}
		if _, err := c.Project("web").Firewall().Policies().Get(ctx, "base"); err != nil {
			t.Errorf("%s: the policy is gone: %v", name, err)
		}
	}
}
