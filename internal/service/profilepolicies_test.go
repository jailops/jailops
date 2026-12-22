package service_test

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/service"
	"jailops.net/jailops/sdk/api"
)

// profilePolicyEnv: policies floor, ssh, web-public and extra in project alpha, profile base giving ssh, and jail db on
// that profile with no policy of its own.
func profilePolicyEnv(t *testing.T) (*dtest.Env, *service.Service, context.Context) {
	t.Helper()
	e, s := newEnv(t)
	alpha := as(globalAdmin, dtest.SeedProject)
	for _, n := range []string{"floor", "ssh", "web-public", "extra"} {
		if _, err := s.CreatePolicy(alpha, api.FirewallPolicy{Metadata: api.ObjectMeta{Name: n}, Spec: api.FirewallPolicySpec{DefaultIn: "deny"}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CreateProfile(alpha, api.Profile{Metadata: api.ObjectMeta{Name: "base"}, Spec: api.ProfileSpec{Config: map[string]string{"firewall.policies": "ssh"}}}); err != nil {
		t.Fatal(err)
	}
	db := dtest.WebJail("db")
	db.Spec.Profiles = []string{"base"}
	mkJail(t, e, s, alpha, db)
	return e, s, alpha
}

func reachPolicies(t *testing.T, s *service.Service, ctx context.Context, jail string) string {
	t.Helper()
	r, err := s.JailReach(ctx, jail)
	if err != nil || r.Error != "" {
		t.Fatalf("reach %s: %v %s", jail, err, r.Error)
	}
	var out []string
	for _, p := range r.Policies {
		out = append(out, p.Name+"/"+p.Source)
	}
	return strings.Join(out, " ")
}

// An attach to a jail that gets its policies from a profile adds to them: the profile's list with the new policy becomes
// the jail's own, so the profile's policy stays. A detach takes one out the same way; one that the profile would give
// back is refused.
func TestAttachKeepsTheProfilesPolicies(t *testing.T) {
	_, s, alpha := profilePolicyEnv(t)
	change := func(ch api.ConfigChange) error {
		op, err := s.ConfigureJail(alpha, "db", ch, false)
		if err != nil {
			return err
		}
		if got := wait(t, s, op); got.Status != api.OpSuccess {
			t.Fatalf("%+v", got.Error)
		}
		return nil
	}
	// the profile's only policy cannot be detached: with no list of its own the jail gets the profile's again
	err := change(api.ConfigChange{Remove: map[string]string{"firewall.policies": "ssh"}})
	wantCode(t, err, api.CodeInvalid)
	if !strings.Contains(err.Error(), "profile base") || !strings.Contains(err.Error(), "jailops profile edit base") {
		t.Fatalf("refusal: %v", err)
	}
	if err := change(api.ConfigChange{Add: map[string]string{"firewall.policies": "web-public"}}); err != nil {
		t.Fatal(err)
	}
	db, _ := s.GetJail(alpha, "db")
	if !slices.Equal(db.Spec.Firewall.Policies, []string{"ssh", "web-public"}) {
		t.Fatalf("own list: %q", db.Spec.Firewall.Policies)
	}
	if got := reachPolicies(t, s, alpha, "db"); got != "ssh/jail web-public/jail" {
		t.Fatalf("rendered: %s", got)
	}
	// a detach of the profile's policy now takes it out of the jail's own list
	if err := change(api.ConfigChange{Remove: map[string]string{"firewall.policies": "ssh"}}); err != nil {
		t.Fatal(err)
	}
	if got := reachPolicies(t, s, alpha, "db"); got != "web-public/jail" {
		t.Fatalf("after the detach: %s", got)
	}
	// the last own policy: the profile's list applies again, which is said by the render
	if err := change(api.ConfigChange{Remove: map[string]string{"firewall.policies": "web-public"}}); err != nil {
		t.Fatal(err)
	}
	if got := reachPolicies(t, s, alpha, "db"); got != "ssh/jail" {
		t.Fatalf("back to the profile: %s", got)
	}
}

// A policy that a jail or a profile names is not made mandatory (it would be rendered twice, and the jail could not be
// changed any more); the refusal names them and the commands that free it.
func TestMandatoryRefusedWhileNamed(t *testing.T) {
	e, s, alpha := profilePolicyEnv(t)
	web := dtest.WebJail("web")
	web.Spec.Firewall.Policies = []string{"web-public"}
	mkJail(t, e, s, alpha, web)
	g := as(globalAdmin, "")
	mandatory := func(n string) error {
		p, _ := s.GetProject(g, dtest.SeedProject)
		p.Spec.FirewallPolicies = []string{n}
		_, err := s.UpdateProject(g, dtest.SeedProject, p, service.AnyGeneration)
		return err
	}
	err := mandatory("web-public")
	wantCode(t, err, api.CodePreconditionFailed)
	if !strings.Contains(err.Error(), "attached to jail web") || !strings.Contains(err.Error(), "jailops firewall policy detach web-public web") {
		t.Fatalf("own list: %v", err)
	}
	err = mandatory("ssh")
	wantCode(t, err, api.CodePreconditionFailed)
	if !strings.Contains(err.Error(), "named by profile base (jail db gets it from a profile)") || !strings.Contains(err.Error(), "jailops profile edit base") {
		t.Fatalf("profile: %v", err)
	}
	if err := mandatory("floor"); err != nil {
		t.Fatal(err)
	}
}

// A project stored with a mandatory policy that a jail also names (before that was refused): the policy is rendered once,
// and the jail's next change is refused with the command that fixes it, which works.
func TestMandatoryNamedByAJailRendersOnce(t *testing.T) {
	e, s, alpha := profilePolicyEnv(t)
	web := dtest.WebJail("web")
	web.Spec.Firewall.Policies = []string{"web-public", "extra"}
	mkJail(t, e, s, alpha, web)
	if err := service.SetMandatoryRaw(s, dtest.SeedProject, []string{"web-public"}); err != nil {
		t.Fatal(err)
	}
	if got := reachPolicies(t, s, alpha, "web"); got != "web-public/project extra/jail" {
		t.Fatalf("rendered: %s", got)
	}
	op, err := s.ConfigureJail(alpha, "web", api.ConfigChange{Add: map[string]string{"firewall.tags": "x"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := wait(t, s, op); got.Error == nil || got.Error.Code != api.CodeInvalid || !strings.Contains(got.Error.Hint, "jailops config set web firewall.policies extra") {
		t.Fatalf("an unrelated change: %+v", got.Error)
	}
	op, err = s.ConfigureJail(alpha, "web", api.ConfigChange{Set: map[string]string{"firewall.policies": "extra"}}, false)
	mustOp(t, s, op, err)
}

// The policies a profile names are checked as a jail's are: they exist and are not mandatory. A host-level profile is
// checked for the jails that take it up.
func TestProfilePoliciesAreChecked(t *testing.T) {
	_, s, alpha := profilePolicyEnv(t)
	mk := func(name, policies string) error {
		_, err := s.CreateProfile(alpha, api.Profile{Metadata: api.ObjectMeta{Name: name}, Spec: api.ProfileSpec{Config: map[string]string{"firewall.policies": policies}}})
		return err
	}
	err := mk("bad", "ssh,nosuch")
	wantCode(t, err, api.CodeNotFound)
	if !strings.Contains(err.Error(), `firewall policy "nosuch" of profile bad does not exist`) {
		t.Fatalf("missing: %v", err)
	}
	p, _ := s.GetProject(as(globalAdmin, ""), dtest.SeedProject)
	p.Spec.FirewallPolicies = []string{"floor"}
	if _, err := s.UpdateProject(as(globalAdmin, ""), dtest.SeedProject, p, service.AnyGeneration); err != nil {
		t.Fatal(err)
	}
	wantCode(t, mk("dup", "floor"), api.CodeInvalid)
	// an update of a profile that a jail uses to a policy that does not exist
	base, _ := s.GetProfile(alpha, "base")
	base.Spec.Config["firewall.policies"] = "nosuch"
	_, err = s.UpdateProfile(alpha, "base", base, service.AnyGeneration)
	wantCode(t, err, api.CodeNotFound)
	// a host-level profile names the policies of the jail's project: a jail of a project without it is refused, and
	// the refusal names the profile
	host := as(globalAdmin, api.HostProfileProject)
	if _, err := s.CreateProfile(host, api.Profile{Metadata: api.ObjectMeta{Name: "everywhere"}, Spec: api.ProfileSpec{Config: map[string]string{"firewall.policies": "nosuch"}}}); err != nil {
		t.Fatal(err)
	}
	j := dtest.WebJail("mail")
	j.Spec.Profiles = []string{"everywhere"}
	_, err = s.CreateJail(alpha, j)
	wantCode(t, err, api.CodeNotFound)
	if !strings.Contains(err.Error(), "of profile everywhere") || !strings.Contains(err.Error(), "jailops profile edit everywhere --project host") {
		t.Fatalf("host profile: %v", err)
	}
}

// A policy that a profile names is not deleted, whether or not a jail uses the profile, and the refusal names every jail
// and profile that holds it.
func TestPolicyDeleteRefusedWhileNamed(t *testing.T) {
	e, s, alpha := profilePolicyEnv(t)
	if _, err := s.CreateProfile(alpha, api.Profile{Metadata: api.ObjectMeta{Name: "spare"}, Spec: api.ProfileSpec{Config: map[string]string{"firewall.policies": "extra"}}}); err != nil {
		t.Fatal(err)
	}
	err := s.DeletePolicy(alpha, "extra", service.AnyGeneration)
	wantCode(t, err, api.CodeBusy)
	if !strings.Contains(err.Error(), "named by profile spare") {
		t.Fatalf("unused profile: %v", err)
	}
	for _, n := range []string{"web", "mail"} {
		j := dtest.WebJail(n)
		j.Spec.Firewall.Policies = []string{"ssh"}
		mkJail(t, e, s, alpha, j)
	}
	err = s.DeletePolicy(alpha, "ssh", service.AnyGeneration)
	wantCode(t, err, api.CodeBusy)
	for _, want := range []string{"attached to jails mail, web", "named by profile base", "(jail db gets it from a profile)", "jailops firewall policy detach ssh mail web", "jailops profile edit base"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("want %q in %v", want, err)
		}
	}
}

// A running jail whose stored profile names a policy that does not exist cannot be rendered: its status says so after the
// next pass, and names the profile.
func TestUnrenderableJailHasACondition(t *testing.T) {
	e, s, alpha := profilePolicyEnv(t)
	web := dtest.WebJail("web")
	web.Spec.Profiles = []string{"base"}
	startJail(t, e, s, dtest.SeedProject, web)
	if err := service.SetProfileRaw(s, dtest.SeedProject, "base", api.ProfileSpec{Config: map[string]string{"firewall.policies": "gone"}}); err != nil {
		t.Fatal(err)
	}
	e.D.Reconciler().Pass(context.Background())
	j, err := s.GetJail(alpha, "web")
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(j.Status.Conditions, func(c api.Condition) bool { return c.Type == "Ready" })
	if i < 0 {
		t.Fatalf("no Ready condition: %+v", j.Status.Conditions)
	}
	c := j.Status.Conditions[i]
	if c.Status != api.ConditionFalse || c.Reason != "Invalid" || !strings.Contains(c.Message, `firewall policy "gone" of profile base`) {
		t.Fatalf("condition: %+v", c)
	}
}

// The warning about an allow rule that restricts nothing reads the policies a jail gets from its profile as well.
func TestOpenInboundWarningSeesTheProfilesPolicies(t *testing.T) {
	e, s := newEnv(t)
	alpha := as(globalAdmin, dtest.SeedProject)
	if _, err := s.CreateAddressSet(alpha, api.AddressSet{Metadata: api.ObjectMeta{Name: "office"}, Spec: api.AddressSetSpec{Addresses: api.Entries("192.0.2.0/24")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreatePolicy(alpha, api.FirewallPolicy{Metadata: api.ObjectMeta{Name: "ssh"}, Spec: api.FirewallPolicySpec{
		Rules: []api.FirewallRule{{Action: "allow", Direction: "in", Proto: "tcp", From: []string{"set:office"}, Ports: []string{"22"}}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateProfile(alpha, api.Profile{Metadata: api.ObjectMeta{Name: "base"}, Spec: api.ProfileSpec{Config: map[string]string{"firewall.policies": "ssh"}}}); err != nil {
		t.Fatal(err)
	}
	db := dtest.WebJail("db")
	db.Spec.Profiles = []string{"base"}
	mkJail(t, e, s, alpha, db)
	j, err := s.GetJail(alpha, "db")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(j.Status.Warnings, func(w string) bool { return strings.Contains(w, "policy ssh allows tcp 22 from set:office") }) {
		t.Fatalf("warnings: %q", j.Status.Warnings)
	}
}

// A host-level profile holds a policy of a project only where a jail of that project uses the profile: another project
// with a policy of the same name deletes it and makes it mandatory freely.
func TestHostProfileHoldsAPolicyWhereAJailUsesIt(t *testing.T) {
	e, s, alpha := profilePolicyEnv(t)
	if _, err := s.CreateProfile(as(globalAdmin, api.HostProfileProject), api.Profile{Metadata: api.ObjectMeta{Name: "corp"}, Spec: api.ProfileSpec{Config: map[string]string{"firewall.policies": "extra"}}}); err != nil {
		t.Fatal(err)
	}
	mail := dtest.WebJail("mail")
	mail.Spec.Profiles = []string{"corp"}
	mkJail(t, e, s, alpha, mail)
	// a detach that the host-level profile would undo names it with --project host
	_, err := s.ConfigureJail(alpha, "mail", api.ConfigChange{Remove: map[string]string{"firewall.policies": "extra"}}, false)
	wantCode(t, err, api.CodeInvalid)
	if !strings.Contains(err.Error(), "jailops profile edit corp --project host") {
		t.Fatalf("detach: %v", err)
	}
	makeProject(t, e, "beta")
	beta := as(globalAdmin, "beta")
	if _, err := s.CreatePolicy(beta, api.FirewallPolicy{Metadata: api.ObjectMeta{Name: "extra"}}); err != nil {
		t.Fatal(err)
	}
	g := as(globalAdmin, "")
	p, _ := s.GetProject(g, "beta")
	p.Spec.FirewallPolicies = []string{"extra"}
	if _, err := s.UpdateProject(g, "beta", p, service.AnyGeneration); err != nil {
		t.Fatalf("mandatory in a project where no jail uses the host-level profile: %v", err)
	}
	p, _ = s.GetProject(g, "beta")
	p.Spec.FirewallPolicies = nil
	if _, err := s.UpdateProject(g, "beta", p, service.AnyGeneration); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePolicy(beta, "extra", service.AnyGeneration); err != nil {
		t.Fatalf("delete in a project where no jail uses the host-level profile: %v", err)
	}
	err = s.DeletePolicy(alpha, "extra", service.AnyGeneration)
	wantCode(t, err, api.CodeBusy)
	if !strings.Contains(err.Error(), "named by host-level profile corp (jail mail gets it from a profile)") || !strings.Contains(err.Error(), "jailops profile edit corp --project host") {
		t.Fatalf("where a jail uses it: %v", err)
	}
}

// An edit of a later profile that stops setting the list gives the jail the list of an earlier one: that list is
// checked as well, and the refusal names the earlier profile, a host-level one with --project host.
func TestProfileEditChecksTheListItUncovers(t *testing.T) {
	e, s, alpha := profilePolicyEnv(t)
	if _, err := s.CreateProfile(as(globalAdmin, api.HostProfileProject), api.Profile{Metadata: api.ObjectMeta{Name: "wide"}, Spec: api.ProfileSpec{Config: map[string]string{"firewall.policies": "nosuch"}}}); err != nil {
		t.Fatal(err)
	}
	mail := dtest.WebJail("mail")
	mail.Spec.Profiles = []string{"wide", "base"} // base's list wins
	mkJail(t, e, s, alpha, mail)
	base, _ := s.GetProfile(alpha, "base")
	delete(base.Spec.Config, "firewall.policies")
	_, err := s.UpdateProfile(alpha, "base", base, service.AnyGeneration)
	wantCode(t, err, api.CodeNotFound)
	if !strings.Contains(err.Error(), `jail "alpha/mail" would no longer be rendered: firewall policy "nosuch" of profile wide`) || !strings.Contains(err.Error(), "jailops profile edit wide --project host") {
		t.Fatalf("uncovered list: %v", err)
	}
}

// An operator of a project changes a jail that gets a policy with a raw PF fragment from a project profile: the policy is
// not new to the jail, so the change is not a global administrator's.
func TestRawPolicyOfAProfileIsNotNewToItsJail(t *testing.T) {
	e, s, alpha := profilePolicyEnv(t)
	if _, err := s.CreatePolicy(alpha, api.FirewallPolicy{Metadata: api.ObjectMeta{Name: "raw"}, Spec: api.FirewallPolicySpec{Raw: "block drop quick on lo0 all\n"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateProfile(alpha, api.Profile{Metadata: api.ObjectMeta{Name: "rawbase"}, Spec: api.ProfileSpec{Config: map[string]string{"firewall.policies": "raw"}}}); err != nil {
		t.Fatal(err)
	}
	web := dtest.WebJail("web")
	web.Spec.Profiles = []string{"rawbase"}
	mkJail(t, e, s, alpha, web)
	ann := as(alphaOnly, dtest.SeedProject)
	op, err := s.ConfigureJail(ann, "web", api.ConfigChange{Add: map[string]string{"firewall.tags": "x"}}, false)
	mustOp(t, s, op, err)
	op, err = s.ConfigureJail(ann, "web", api.ConfigChange{Add: map[string]string{"firewall.policies": "extra"}}, false)
	mustOp(t, s, op, err)
}

// A refusal of a policy detail: detail.jails only when a jail holds it, sorted, and detail.profiles.
func TestPolicyDeleteDetail(t *testing.T) {
	e, s, alpha := profilePolicyEnv(t)
	if _, err := s.CreateProfile(alpha, api.Profile{Metadata: api.ObjectMeta{Name: "spare"}, Spec: api.ProfileSpec{Config: map[string]string{"firewall.policies": "extra"}}}); err != nil {
		t.Fatal(err)
	}
	detail := func(name string) map[string]string {
		t.Helper()
		var ae *api.Error
		if err := s.DeletePolicy(alpha, name, service.AnyGeneration); !errors.As(err, &ae) || ae.Code != api.CodeBusy {
			t.Fatalf("delete %s: %v", name, err)
		}
		return ae.Detail
	}
	if d := detail("extra"); !maps.Equal(d, map[string]string{"profiles": "spare"}) {
		t.Fatalf("profile only: %q", d)
	}
	web := dtest.WebJail("web")
	web.Spec.Firewall.Policies = []string{"ssh"}
	mkJail(t, e, s, alpha, web)
	if d := detail("ssh"); !maps.Equal(d, map[string]string{"jails": "db,web", "profiles": "base"}) {
		t.Fatalf("jails and a profile: %q", d)
	}
}

// A jail stored with two mandatory policies in its own list (before that was refused): the hint of a refused change is
// one command that takes all of them out, and it works.
func TestTwoMandatoryInTheOwnListHaveAWayOut(t *testing.T) {
	e, s, alpha := profilePolicyEnv(t)
	web := dtest.WebJail("web")
	web.Spec.Firewall.Policies = []string{"web-public", "extra", "ssh"}
	mkJail(t, e, s, alpha, web)
	if err := service.SetMandatoryRaw(s, dtest.SeedProject, []string{"web-public", "extra"}); err != nil {
		t.Fatal(err)
	}
	for _, ch := range []api.ConfigChange{
		{Add: map[string]string{"firewall.tags": "x"}},
		{Remove: map[string]string{"firewall.policies": "web-public"}},
		{Remove: map[string]string{"firewall.policies": "extra"}},
	} {
		op, err := s.ConfigureJail(alpha, "web", ch, false)
		if err != nil {
			t.Fatal(err)
		}
		if got := wait(t, s, op); got.Error == nil || !strings.Contains(got.Error.Hint, "jailops config set web firewall.policies ssh") {
			t.Fatalf("%+v: %+v", ch, got.Error)
		}
	}
	op, err := s.ConfigureJail(alpha, "web", api.ConfigChange{Set: map[string]string{"firewall.policies": "ssh"}}, false)
	mustOp(t, s, op, err)
}

// A profile does not name a policy twice.
func TestProfileNamesAPolicyOnce(t *testing.T) {
	_, s, alpha := profilePolicyEnv(t)
	_, err := s.CreateProfile(alpha, api.Profile{Metadata: api.ObjectMeta{Name: "twice"}, Spec: api.ProfileSpec{Config: map[string]string{"firewall.policies": "ssh,ssh"}}})
	wantCode(t, err, api.CodeInvalid)
	_, err = s.CreateProfile(as(globalAdmin, api.HostProfileProject), api.Profile{Metadata: api.ObjectMeta{Name: "twice"}, Spec: api.ProfileSpec{Config: map[string]string{"firewall.policies": "ssh,ssh"}}})
	wantCode(t, err, api.CodeInvalid)
}
