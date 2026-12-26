package service

import (
	"fmt"
	"slices"
	"testing"

	"jailops.net/jailops/internal/render"
	"jailops.net/jailops/sdk/api"
)

// The hints of a firewall test build the anchor of a candidate policy only when it has an enabled allow rule in the
// direction that was blocked, once, and build no more once enough hints are found.
func TestAllowingHintsBuildsOnlyWhatItNeeds(t *testing.T) {
	rule := func(action, dir string, disabled bool) api.FirewallRule {
		return api.FirewallRule{Action: action, Direction: dir, Proto: "tcp", Ports: []string{"443"}, Disabled: disabled}
	}
	mk := func(name string, rules ...api.FirewallRule) *unattachedPolicy {
		return &unattachedPolicy{name: name, spec: api.FirewallPolicySpec{Rules: rules}}
	}
	cands := []*unattachedPolicy{
		mk("empty"),
		mk("deny-only", rule("deny", "in", false)),
		mk("outbound", rule("allow", "out", false)),
		mk("switched-off", rule("allow", "in", true)),
		mk("a", rule("allow", "in", false)),
		mk("b", rule("deny", "in", false), rule("allow", "in", false)),
		mk("c", rule("allow", "in", false)),
		mk("d", rule("allow", "in", false)),
	}
	var built []string
	build := func(u *unattachedPolicy) *render.Anchor {
		built = append(built, u.name)
		return &render.Anchor{}
	}
	text := func(u *unattachedPolicy, _ *render.Anchor) string { return fmt.Sprintf("policy %s", u.name) }
	got := allowingHints(cands, "in", 3, build, text)
	if !slices.Equal(got, []string{"policy a", "policy b", "policy c"}) || !slices.Equal(built, []string{"a", "b", "c"}) {
		t.Fatalf("hints %q, built %q", got, built)
	}
	// a second hop of the same test builds nothing again
	built = nil
	if got := allowingHints(cands, "in", 1, build, text); !slices.Equal(got, []string{"policy a"}) || len(built) != 0 {
		t.Fatalf("again: hints %q, built %q", got, built)
	}
	// the other direction: only the policy with an allow out rule is built
	if allowingHints(cands, "out", 3, build, text); !slices.Equal(built, []string{"outbound"}) {
		t.Fatalf("out: built %q", built)
	}
}
