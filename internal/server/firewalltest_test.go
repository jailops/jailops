package server_test

import (
	"slices"
	"strings"
	"testing"

	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/sdk/api"
)

// The firewall test walks the anchors that are rendered: a database jail that only an allow-list reaches, under a
// project policy that denies inbound and lets ping through.
func TestFirewallTestWalksTheRenderedAnchors(t *testing.T) {
	e := seeded(t)
	c := ctxT(t)
	fw := e.Admin.Firewall()
	mk := func(name string, spec api.FirewallPolicySpec) {
		t.Helper()
		if _, err := fw.Policies().Create(c, api.FirewallPolicy{Metadata: api.ObjectMeta{Name: name}, Spec: spec}); err != nil {
			t.Fatal(err)
		}
	}
	mk("default", api.FirewallPolicySpec{DefaultIn: "deny", DefaultOut: "allow", Rules: []api.FirewallRule{
		{Action: "allow", Direction: "in", Proto: "icmp", Comment: "ping and ICMP errors"}}})
	startJailIn(t, e.Admin, dtest.WebJailOn("web", "lan"))
	startJailIn(t, e.Admin, dtest.WebJailOn("other", "lan"))
	if _, err := fw.AddressSets().Create(c, api.AddressSet{Metadata: api.ObjectMeta{Name: "postgresql-allow"},
		Spec: api.AddressSetSpec{Addresses: []api.AddressEntry{{Address: "jail:web", Comment: "the web jail"}}}}); err != nil {
		t.Fatal(err)
	}
	mk("postgres", api.FirewallPolicySpec{DefaultIn: "deny", DefaultOut: "allow", Rules: []api.FirewallRule{
		{Action: "allow", Direction: "in", Proto: "tcp", From: []string{"set:postgresql-allow"}, Ports: []string{"5432"}, Comment: "who may reach PostgreSQL"}}})
	p, err := e.Admin.Projects().Get(c, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	p.Spec.FirewallPolicies = []string{"default"}
	if _, err := e.Admin.Projects().Update(c, "alpha", p, ""); err != nil {
		t.Fatal(err)
	}
	db := dtest.WebJailOn("db", "lan")
	db.Spec.Firewall.Policies = []string{"postgres"}
	startJailIn(t, e.Admin, db)

	test := func(from, to, proto string, port int) api.FirewallTestResult {
		t.Helper()
		res, err := fw.Test(c, api.FirewallTestRequest{From: from, To: to, Proto: proto, Port: port})
		if err != nil {
			t.Fatalf("%s -> %s: %v", from, to, err)
		}
		return res
	}
	last := func(res api.FirewallTestResult) api.FirewallTestHop {
		cs := res.Cases[0]
		return cs.Hops[len(cs.Hops)-1]
	}

	// the allow-list reaches the database port; both hops pass, and the rule that let it in is named
	res := test("jail:web", "jail:db", "tcp", 5432)
	if res.Verdict != api.TestPass || len(res.Cases) != 1 || len(res.Cases[0].Hops) != 2 {
		t.Fatalf("web -> db:5432: %+v", res)
	}
	by := last(res).DecidedBy
	if by == nil || by.Stage != "policy" || by.Policy != "postgres" || by.Rule != 1 || by.Comment != "who may reach PostgreSQL" || !strings.Contains(by.PF, "5432") {
		t.Fatalf("the rule that let web in: %+v", by)
	}
	if h := res.Cases[0].Hops[0]; h.Side != "source" || h.Direction != "in" || h.Jail != "web" {
		t.Fatalf("the first hop is the source jail's own link: %+v", h)
	}
	if h := last(res); h.Side != "destination" || h.Direction != "out" || h.Anchor != "jailops/alpha/db" {
		t.Fatalf("the last hop is the destination's own link: %+v", h)
	}
	// another port, and another jail, are blocked by the default of the destination
	for _, c := range []struct {
		from string
		port int
	}{{"jail:web", 5433}, {"jail:other", 5432}, {"host", 5432}} {
		res := test(c.from, "jail:db", "tcp", c.port)
		if res.Verdict != api.TestBlock {
			t.Fatalf("%s -> db:%d should be blocked: %+v", c.from, c.port, res)
		}
		if by := last(res).DecidedBy; by == nil || by.Stage != "default" {
			t.Fatalf("%s -> db:%d is blocked by the default of the anchor: %+v", c.from, c.port, by)
		}
	}
	// ping comes from the project's policy
	res = test("jail:other", "jail:db", "icmp", 0)
	if by := last(res).DecidedBy; res.Verdict != api.TestPass || by == nil || by.Policy != "default" || !by.ProjectPolicy {
		t.Fatalf("ping other -> db: %+v", res)
	}
	if len(res.Caveats) == 0 || !strings.Contains(strings.Join(res.Caveats, " "), "echo request") {
		t.Fatalf("the ICMP type that was assumed is said: %v", res.Caveats)
	}
	// an address that belongs to a jail is that jail; an address that does not is an external host
	web, err := e.Admin.Jails().Get(c, "web")
	if err != nil {
		t.Fatal(err)
	}
	if res := test(strings.SplitN(web.Spec.Network[0].IPv4, "/", 2)[0], "jail:db", "tcp", 5432); res.Verdict != api.TestPass || res.Cases[0].Hops[0].Jail != "web" {
		t.Fatalf("a jail's address is the jail: %+v", res)
	}
	res = test("192.0.2.7", "jail:db", "tcp", 5432)
	if res.Verdict != api.TestBlock || len(res.Cases[0].Hops) != 1 {
		t.Fatalf("an external address meets only the destination's anchor: %+v", res)
	}
	// refusals say why
	for _, bad := range []struct{ from, to, proto string }{
		{"set:postgresql-allow", "jail:db", "tcp"}, {"jail:nosuch", "jail:db", "tcp"}, {"jail:web", "jail:db", "sctp"}, {"10.0.0.0/8", "jail:db", "tcp"}, {"host", "host", "tcp"},
	} {
		if _, err := fw.Test(c, api.FirewallTestRequest{From: bad.from, To: bad.to, Proto: bad.proto, Port: 1}); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
	if _, err := fw.Test(c, api.FirewallTestRequest{From: "jail:web", To: "jail:db"}); err == nil {
		t.Error("a tcp test without a port was accepted")
	}
	// icmp is the IPv4 protocol and icmp6 the IPv6 one, as in a rule: the other family has no test with it
	for _, req := range []api.FirewallTestRequest{
		{From: "jail:web", To: "jail:db", Proto: "icmp", Family: "6"}, {From: "jail:web", To: "jail:db", Proto: "icmp6", Family: "4"}, {From: "jail:web", To: "jail:db", Proto: "icmp6"}} {
		if _, err := fw.Test(c, req); err == nil {
			t.Errorf("%+v was accepted", req)
		}
	}
}

// A deny rule wins over an allow rule of another policy of the jail, in whatever order they are listed, and the test
// names the allow rule that lost; a disabled rule decides nothing and is named.
func TestFirewallTestDenyWinsAndDisabledRulesDecideNothing(t *testing.T) {
	e := seeded(t)
	c := ctxT(t)
	fw := e.Admin.Firewall()
	mk := func(name string, rules ...api.FirewallRule) {
		t.Helper()
		if _, err := fw.Policies().Create(c, api.FirewallPolicy{Metadata: api.ObjectMeta{Name: name},
			Spec: api.FirewallPolicySpec{DefaultIn: "deny", DefaultOut: "allow", Rules: rules}}); err != nil {
			t.Fatal(err)
		}
	}
	startJailIn(t, e.Admin, dtest.WebJailOn("web", "lan"))
	mk("postgres", api.FirewallRule{Name: "pg from web", Action: "allow", Direction: "in", Proto: "tcp", From: []string{"jail:web"}, Ports: []string{"5432"}})
	mk("quiet", api.FirewallRule{Name: "no web", Action: "deny", Direction: "in", Proto: "tcp", From: []string{"jail:web"}, Ports: []string{"5432"}, Comment: "keep web out"})
	// the deny rule is in the policy that is listed LAST
	db := dtest.WebJailOn("db", "lan")
	db.Spec.Firewall.Policies = []string{"postgres", "quiet"}
	startJailIn(t, e.Admin, db)
	test := func() api.FirewallTestHop {
		t.Helper()
		res, err := fw.Test(c, api.FirewallTestRequest{From: "jail:web", To: "jail:db", Proto: "tcp", Port: 5432})
		if err != nil {
			t.Fatal(err)
		}
		hops := res.Cases[0].Hops
		if res.Verdict != api.TestBlock && res.Verdict != api.TestPass {
			t.Fatalf("%+v", res)
		}
		return hops[len(hops)-1]
	}
	h := test()
	if h.Verdict != api.TestBlock || h.DecidedBy == nil || h.DecidedBy.Policy != "quiet" || h.DecidedBy.Name != "no web" {
		t.Fatalf("the deny rule of the later policy wins: %+v", h)
	}
	if len(h.Skipped) != 1 || h.Skipped[0].Rule.Policy != "postgres" || h.Skipped[0].Rule.Name != "pg from web" || !strings.Contains(h.Skipped[0].Why, "deny rule wins") {
		t.Fatalf("the allow rule that lost is named: %+v", h.Skipped)
	}
	// switch the deny rule off: the allow rule decides, and the disabled rule is named
	q, err := fw.Policies().Get(c, "quiet")
	if err != nil {
		t.Fatal(err)
	}
	q.Spec.Rules[0].Disabled = true
	if _, err := fw.Policies().Update(c, "quiet", q, ""); err != nil {
		t.Fatal(err)
	}
	h = test()
	if h.Verdict != api.TestPass || h.DecidedBy == nil || h.DecidedBy.Policy != "postgres" {
		t.Fatalf("a disabled deny rule stops nothing: %+v", h)
	}
	if len(h.Skipped) != 1 || h.Skipped[0].Why != "disabled" || h.Skipped[0].Rule.Policy != "quiet" || h.Skipped[0].Rule.Rule != 1 {
		t.Fatalf("the disabled rule is named: %+v", h.Skipped)
	}
}

// A raw PF fragment is the administrator's text, which the test does not evaluate: the answer is unknown and names
// the policy, not a guess.
func TestFirewallTestSaysUnknownForARawFragment(t *testing.T) {
	e := seeded(t)
	c := ctxT(t)
	fw := e.Admin.Firewall()
	if _, err := fw.Policies().Create(c, api.FirewallPolicy{Metadata: api.ObjectMeta{Name: "rawpol"},
		Spec: api.FirewallPolicySpec{DefaultIn: "deny", DefaultOut: "allow", Raw: "block drop in quick proto tcp to port 9"}}); err != nil {
		t.Fatal(err)
	}
	j := dtest.WebJailOn("rawjail", "lan")
	j.Spec.Firewall.Policies = []string{"rawpol"}
	startJailIn(t, e.Admin, j)
	startJailIn(t, e.Admin, dtest.WebJailOn("peer", "lan"))
	res, err := fw.Test(c, api.FirewallTestRequest{From: "jail:rawjail", To: "jail:peer", Proto: "tcp", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	h := res.Cases[0].Hops[0]
	if res.Verdict != api.TestUnknown || h.Verdict != api.TestUnknown || !strings.Contains(h.Why, "rawpol") || h.DecidedBy != nil {
		t.Fatalf("a raw fragment: %+v", res)
	}
}

// The test changes nothing but reveals the rules of the project, so it is for operators and up, in the project.
func TestFirewallTestNeedsAnOperator(t *testing.T) {
	e := seeded(t)
	startJailIn(t, e.Admin, dtest.WebJailOn("web", "lan"))
	startJailIn(t, e.Admin, dtest.WebJailOn("db", "lan"))
	req := api.FirewallTestRequest{From: "jail:web", To: "jail:db", Proto: "tcp", Port: 5432}
	if _, err := e.Scoped(api.PermReadonly, "alpha").Firewall().Test(ctxT(t), req); !api.IsCode(err, api.CodeForbidden) {
		t.Fatalf("readonly: %v", err)
	}
	if _, err := e.Scoped(api.PermOperator, "alpha").Firewall().Test(ctxT(t), req); err != nil {
		t.Fatalf("operator: %v", err)
	}
	net := e.MakeNetwork("b")
	if _, err := e.Admin.Projects().Create(ctxT(t), api.Project{Metadata: api.ObjectMeta{Name: "beta"}, Spec: api.ProjectSpec{
		Networks: []api.ProjectNetwork{{Network: net}}, Storage: []api.ProjectStorage{{Storage: "default"}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Scoped(api.PermOperator, "beta").Project("alpha").Firewall().Test(ctxT(t), req); !api.IsCode(err, api.CodeNotFound) {
		t.Fatalf("an operator of another project may not test in alpha: %v", err)
	}
}

// A rule that names a jail that does not exist matches nobody, and the test says so: the table is empty.
func TestFirewallTestSaysWhenARuleNamesAJailThatIsNotThere(t *testing.T) {
	e := seeded(t)
	c := ctxT(t)
	fw := e.Admin.Firewall()
	if _, err := fw.Policies().Create(c, api.FirewallPolicy{Metadata: api.ObjectMeta{Name: "pg"}, Spec: api.FirewallPolicySpec{
		DefaultIn: "deny", DefaultOut: "allow", Rules: []api.FirewallRule{
			{Action: "allow", Direction: "in", Proto: "tcp", From: []string{"jail:ghost"}, Ports: []string{"5432"}}}}}); err != nil {
		t.Fatal(err)
	}
	startJailIn(t, e.Admin, dtest.WebJailOn("web", "lan"))
	db := dtest.WebJailOn("db", "lan")
	db.Spec.Firewall.Policies = []string{"pg"}
	startJailIn(t, e.Admin, db)
	res, err := fw.Test(c, api.FirewallTestRequest{From: "jail:web", To: "jail:db", Proto: "tcp", Port: 5432})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != api.TestBlock || !strings.Contains(strings.Join(res.Caveats, "\n"), "policy pg rule 1 names jail:ghost, which does not exist") {
		t.Fatalf("%s: %v", res.Verdict, res.Caveats)
	}
	// the old syntax and a set are refused as ends
	for _, end := range []string{"@web", "set:office", "tag:x"} {
		if _, err := fw.Test(c, api.FirewallTestRequest{From: end, To: "jail:db", Proto: "tcp", Port: 5432}); err == nil {
			t.Errorf("%q was accepted as an end", end)
		}
	}
}

// A connection from outside meets the jail's own firewall on the uplink first: an allow rule with an external source
// admits it there, and a jail with only defaults is closed from the Internet whatever its default_in says. The network
// is an IPv6 proxy network behind em0 (the layout of a host with one /128 on a shared segment) and an IPv4 subnet
// the upstream routes (no NAT).
func TestFirewallTestMeetsTheUplinkOfAJailFromOutside(t *testing.T) {
	e := seeded(t)
	c := ctxT(t)
	fw := e.Admin.Firewall()
	if _, err := e.Admin.Networks().Create(c, api.Network{Metadata: api.ObjectMeta{Name: "pub"}, Spec: api.NetworkSpec{Uplink: "em0",
		IPv4: &api.IPv4Net{Subnet: "10.99.0.0/24", Gateway: "10.99.0.1", Range: "10.99.0.10-10.99.0.50"},
		IPv6: &api.IPv6Net{NDPProxy: true, Subnet: "2001:db8:1:2:100::/80", Range: "2001:db8:1:2:100::10-2001:db8:1:2:100::ff"}}}); err != nil {
		t.Fatal(err)
	}
	p, err := e.Admin.Projects().Get(c, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	p.Spec.Networks = append(p.Spec.Networks, api.ProjectNetwork{Network: "pub"})
	if _, err := e.Admin.Projects().Update(c, "alpha", p, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Policies().Create(c, api.FirewallPolicy{Metadata: api.ObjectMeta{Name: "ssh"}, Spec: api.FirewallPolicySpec{DefaultIn: "allow", DefaultOut: "allow",
		Rules: []api.FirewallRule{{Name: "ssh", Action: "allow", Direction: "in", Proto: "tcp", From: []string{"any"}, Ports: []string{"2282"}, Comment: "ssh from anywhere"}}}}); err != nil {
		t.Fatal(err)
	}
	on := func(name string) api.Jail {
		j := dtest.WebJailOn(name, "pub")
		j.Spec.Network[0].IPv6 = "auto"
		return j
	}
	open := on("open")
	open.Spec.Firewall.Policies = []string{"ssh"}
	startJailIn(t, e.Admin, open)
	startJailIn(t, e.Admin, on("closed")) // no policy: default_in allow, and no rule that names the Internet
	test := func(from, to string, port int, family string) api.FirewallTestResult {
		t.Helper()
		res, err := fw.Test(c, api.FirewallTestRequest{From: from, To: to, Proto: "tcp", Port: port, Family: family})
		if err != nil {
			t.Fatalf("%s -> %s: %v", from, to, err)
		}
		return res
	}
	for _, f := range []struct{ family, outside, inside string }{
		{"6", "2001:db8:9::77", "2001:db8:1:2:100::99"}, {"4", "198.51.100.77", "10.99.0.99"},
	} {
		// the rule admits the port on the uplink, and then the jail's link
		res := test(f.outside, "jail:open", 2282, f.family)
		hops := res.Cases[0].Hops
		if res.Verdict != api.TestPass || len(hops) != 2 || hops[0].Side != "uplink" || hops[0].Direction != "in" || hops[1].Side != "destination" {
			t.Fatalf("IPv%s outside -> open:2282: %+v", f.family, res)
		}
		if by := hops[0].DecidedBy; by == nil || by.Policy != "ssh" || by.Rule != 1 || !strings.Contains(by.PF, " on em0 ") {
			t.Fatalf("IPv%s the rule that let it in on the uplink: %+v", f.family, by)
		}
		// another port is not named: blocked on the uplink, and the answer says whose rule decides then
		res = test(f.outside, "jail:open", 2283, f.family)
		hops = res.Cases[0].Hops
		if res.Verdict != api.TestBlock || len(hops) != 1 || hops[0].Side != "uplink" || !strings.Contains(hops[0].Why, "uplink em0") {
			t.Fatalf("IPv%s outside -> open:2283: %+v", f.family, res)
		}
		// a jail with only defaults is closed from outside, although its default_in is allow
		res = test(f.outside, "jail:closed", 2282, f.family)
		if res.Verdict != api.TestBlock || len(res.Cases[0].Hops) != 1 || res.Cases[0].Hops[0].Side != "uplink" {
			t.Fatalf("IPv%s outside -> closed:2282: %+v", f.family, res)
		}
		// a source inside a network of JailOps does not arrive on an uplink: no uplink hop, and the test says so
		res = test(f.inside, "jail:open", 2282, f.family)
		if res.Cases[0].Hops[0].Side == "uplink" || !strings.Contains(strings.Join(res.Caveats, " "), "inside a network of JailOps") {
			t.Fatalf("IPv%s an address of the network: %+v", f.family, res)
		}
	}
	// doctor says which jails the Internet can reach: the one with the rule, not the one with only defaults
	rep, err := e.Admin.Doctor(c)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ck := range rep.Checks {
		if ck.Name == "jails.exposed" {
			found = true
			if ck.Status != api.DoctorInfo || !strings.Contains(ck.Message, "alpha/open") || !strings.Contains(ck.Message, "2282") || strings.Contains(ck.Message, "alpha/closed") {
				t.Errorf("jails.exposed: %+v", ck)
			}
		}
	}
	if !found {
		t.Error("doctor has no jails.exposed line")
	}
}

// A connection that the default blocks names the policy of the project that would allow it but that no jail uses, and
// how to attach it; 'firewall show' names it too. A hop that a rule blocks names none: attaching a policy does not undo
// a deny rule.
func TestFirewallTestNamesAnUnattachedPolicyThatWouldAllow(t *testing.T) {
	e := seeded(t)
	c := ctxT(t)
	fw := e.Admin.Firewall()
	mk := func(name string, spec api.FirewallPolicySpec) {
		t.Helper()
		if _, err := fw.Policies().Create(c, api.FirewallPolicy{Metadata: api.ObjectMeta{Name: name}, Spec: spec}); err != nil {
			t.Fatal(err)
		}
	}
	mk("floor", api.FirewallPolicySpec{DefaultIn: "deny", Rules: []api.FirewallRule{
		{Action: "deny", Direction: "in", Proto: "tcp", Ports: []string{"6000"}, Comment: "never X11"}}})
	p, err := e.Admin.Projects().Get(c, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	p.Spec.FirewallPolicies = []string{"floor"}
	if _, err := e.Admin.Projects().Update(c, "alpha", p, ""); err != nil {
		t.Fatal(err)
	}
	startJailIn(t, e.Admin, dtest.WebJailOn("web", "lan"))
	startJailIn(t, e.Admin, dtest.WebJailOn("db", "lan"))
	if _, err := fw.AddressSets().Create(c, api.AddressSet{Metadata: api.ObjectMeta{Name: "pg-allow"},
		Spec: api.AddressSetSpec{Addresses: []api.AddressEntry{{Address: "jail:web", Comment: "the web jail"}}}}); err != nil {
		t.Fatal(err)
	}
	mk("postgres", api.FirewallPolicySpec{Rules: []api.FirewallRule{
		{Action: "allow", Direction: "in", Proto: "tcp", From: []string{"set:pg-allow"}, Ports: []string{"5432"}, Comment: "who may reach PostgreSQL"},
		{Action: "allow", Direction: "in", Proto: "tcp", From: []string{"set:pg-allow"}, Ports: []string{"6000"}, Comment: "blocked by the floor"}}})
	test := func(port int) api.FirewallTestResult {
		t.Helper()
		res, err := fw.Test(c, api.FirewallTestRequest{From: "jail:web", To: "jail:db", Port: port})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	want := "policy postgres rule 1 would allow this but is attached to no jail: jailops firewall policy attach postgres db"
	res := test(5432)
	if last := res.Cases[0].Hops[len(res.Cases[0].Hops)-1]; res.Verdict != api.TestBlock || last.DecidedBy == nil || last.DecidedBy.Stage != "default" {
		t.Fatalf("web -> db:5432 is blocked by the default: %+v", res)
	}
	if len(res.Hints) != 1 || res.Hints[0] != want {
		t.Fatalf("hints of web -> db:5432: %q", res.Hints)
	}
	// no policy allows 5433; the floor's deny rule decides 6000 although postgres allows it
	for _, port := range []int{5433, 6000} {
		if res := test(port); res.Verdict != api.TestBlock || len(res.Hints) != 0 {
			t.Fatalf("web -> db:%d: %s %q", port, res.Verdict, res.Hints)
		}
	}
	r, err := e.Admin.Jails().Reach(c, "db")
	if err != nil {
		t.Fatal(err)
	}
	note := "policy postgres has allow in rules but is attached to no jail: jailops firewall policy attach postgres db"
	if !slices.Contains(r.Notes, note) {
		t.Fatalf("show db says nothing of postgres: %q", r.Notes)
	}

	// used by another jail, it is named as not attached to this one
	web, err := e.Admin.Jails().Get(c, "web")
	if err != nil {
		t.Fatal(err)
	}
	web.Spec.Firewall.Policies = []string{"postgres"}
	if _, err := e.Admin.Jails().Update(c, "web", web, ""); err != nil {
		t.Fatal(err)
	}
	other := "policy postgres rule 1 would allow this but is not attached to db: jailops firewall policy attach postgres db"
	if res := test(5432); len(res.Hints) != 1 || res.Hints[0] != other {
		t.Fatalf("hints with postgres on web: %q", res.Hints)
	}

	// attached, it lets web in; nothing is hinted any more, here or in show
	db, err := e.Admin.Jails().Get(c, "db")
	if err != nil {
		t.Fatal(err)
	}
	db.Spec.Firewall.Policies = []string{"postgres"}
	if _, err := e.Admin.Jails().Update(c, "db", db, ""); err != nil {
		t.Fatal(err)
	}
	if res := test(5432); res.Verdict != api.TestPass || len(res.Hints) != 0 {
		t.Fatalf("web -> db:5432 once attached: %s %q", res.Verdict, res.Hints)
	}
	for _, j := range []string{"db", "web"} {
		r, err := e.Admin.Jails().Reach(c, j)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range r.Notes {
			if strings.Contains(n, "postgres") {
				t.Fatalf("show %s still names postgres: %q", j, n)
			}
		}
	}
}

// From outside, a hop on the uplink or on a tunnel that nothing admits names the unattached policy that would admit it,
// but only when the jail's own link lets the packet through too: a deny rule without a source stands on the link only,
// and attaching the policy would not get past it.
func TestFirewallTestHintsOnTheUplinkAndTheTunnel(t *testing.T) {
	e := seeded(t)
	c := ctxT(t)
	fw := e.Admin.Firewall()
	if _, err := e.Admin.Networks().Create(c, api.Network{Metadata: api.ObjectMeta{Name: "pub"}, Spec: api.NetworkSpec{Uplink: "em0",
		IPv6: &api.IPv6Net{NDPProxy: true, Subnet: "2001:db8:1:2:100::/80", Range: "2001:db8:1:2:100::10-2001:db8:1:2:100::ff"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Global().WireGuard().Create(c, api.WireGuard{Metadata: api.ObjectMeta{Name: "office"}, Spec: api.WireGuardSpec{
		Mode: api.WireGuardServer, Address: []string{"10.99.0.1/24"}, Networks: []string{"lan"}, Endpoint: "vpn.example.com:51820"}}); err != nil {
		t.Fatal(err)
	}
	p, err := e.Admin.Projects().Get(c, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	p.Spec.Networks = append(p.Spec.Networks, api.ProjectNetwork{Network: "pub"})
	mk := func(name string, spec api.FirewallPolicySpec) {
		t.Helper()
		if _, err := fw.Policies().Create(c, api.FirewallPolicy{Metadata: api.ObjectMeta{Name: name}, Spec: spec}); err != nil {
			t.Fatal(err)
		}
	}
	mk("floor", api.FirewallPolicySpec{Rules: []api.FirewallRule{{Action: "deny", Direction: "in", Proto: "tcp", Ports: []string{"6000"}, Comment: "never X11"}}})
	p.Spec.FirewallPolicies = []string{"floor"}
	if _, err := e.Admin.Projects().Update(c, "alpha", p, ""); err != nil {
		t.Fatal(err)
	}
	edge := dtest.WebJailOn("edge", "pub")
	edge.Spec.Network[0].IPv6, edge.Spec.Network[0].IPv4 = "auto", ""
	startJailIn(t, e.Admin, edge)
	startJailIn(t, e.Admin, dtest.WebJailOn("web", "lan"))
	mk("public", api.FirewallPolicySpec{Rules: []api.FirewallRule{
		{Action: "allow", Direction: "in", Proto: "tcp", From: []string{"any"}, Ports: []string{"443", "6000"}, Comment: "the site"}}})
	for _, c2 := range []struct{ from, to, side string }{{"2001:db8:9::77", "edge", "uplink"}, {"10.99.0.5", "web", "tunnel"}} {
		test := func(port int) api.FirewallTestResult {
			t.Helper()
			res, err := fw.Test(c, api.FirewallTestRequest{From: c2.from, To: "jail:" + c2.to, Proto: "tcp", Port: port})
			if err != nil {
				t.Fatal(err)
			}
			return res
		}
		res := test(443)
		if h := res.Cases[0].Hops; res.Verdict != api.TestBlock || h[len(h)-1].Side != c2.side {
			t.Fatalf("%s -> %s:443 is blocked on the %s: %+v", c2.from, c2.to, c2.side, res)
		}
		want := "policy public rule 1 would allow this but is attached to no jail: jailops firewall policy attach public " + c2.to
		if len(res.Hints) != 1 || res.Hints[0] != want {
			t.Fatalf("%s -> %s:443 hints: %q", c2.from, c2.to, res.Hints)
		}
		// public admits 6000 there, but the floor's deny on the jail's link would still block it
		if res := test(6000); res.Verdict != api.TestBlock || len(res.Hints) != 0 {
			t.Fatalf("%s -> %s:6000: %s %q", c2.from, c2.to, res.Verdict, res.Hints)
		}
	}
}

// What comes from another project is closed by the isolation of projects unless an allow in rule with a source admits
// it: an unattached policy with such a rule is named.
func TestFirewallTestHintsAboveTheIsolationOfProjects(t *testing.T) {
	e := seeded(t)
	c := ctxT(t)
	fw := e.Admin.Firewall()
	net := e.MakeNetwork("b")
	if _, err := e.Admin.Projects().Create(c, api.Project{Metadata: api.ObjectMeta{Name: "beta"}, Spec: api.ProjectSpec{
		Networks: []api.ProjectNetwork{{Network: net}}, Storage: []api.ProjectStorage{{Storage: "default"}}}}); err != nil {
		t.Fatal(err)
	}
	startJailIn(t, e.Admin, dtest.WebJailOn("db", "lan"))
	if _, err := fw.Policies().Create(c, api.FirewallPolicy{Metadata: api.ObjectMeta{Name: "from-beta"}, Spec: api.FirewallPolicySpec{Rules: []api.FirewallRule{
		{Action: "allow", Direction: "in", Proto: "tcp", From: []string{"10.31.0.0/24"}, Ports: []string{"5432"}, Comment: "the reports of beta"}}}}); err != nil {
		t.Fatal(err)
	}
	res, err := fw.Test(c, api.FirewallTestRequest{From: "10.31.0.20", To: "jail:db", Proto: "tcp", Port: 5432})
	if err != nil {
		t.Fatal(err)
	}
	h := res.Cases[0].Hops
	if by := h[len(h)-1].DecidedBy; res.Verdict != api.TestBlock || by == nil || by.Stage != "isolation" {
		t.Fatalf("beta -> db:5432 is closed by the isolation: %+v", res)
	}
	want := "policy from-beta rule 1 would allow this but is attached to no jail: jailops firewall policy attach from-beta db"
	if len(res.Hints) != 1 || res.Hints[0] != want {
		t.Fatalf("hints: %q", res.Hints)
	}
}
