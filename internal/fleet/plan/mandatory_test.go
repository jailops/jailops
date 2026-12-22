package plan

import (
	"strings"
	"testing"

	"jailops.net/jailops/internal/fleet/config"
	"jailops.net/jailops/sdk/api"
)

// A policy its project names as mandatory is deleted only when this plan takes it out of the list first: by the update
// of a declared project, or by Unmandate when the plan deletes the undeclared project too. Otherwise it is blocked.
func TestMandatoryPolicyGoesOnlyWhenThePlanDropsIt(t *testing.T) {
	pk := config.Key{Kind: api.KindProject, Name: "web"}
	live := map[config.Key]Live{pk: {Meta: api.ObjectMeta{Name: "web", UUID: "u1", Generation: 4},
		Spec: api.ProjectSpec{FirewallPolicies: []string{"base", "extra"}}}}
	polDel := func(n string) Item {
		return Item{Kind: api.KindFirewallPolicy, Project: "web", Name: n, Action: ActionDelete, Dangers: []string{"d"}}
	}
	projDel := func(a Action) Item {
		return Item{Kind: api.KindProject, Name: "web", Action: a, LiveUUID: "u1", LiveGeneration: 4}
	}
	update := func(keep ...string) Item {
		return Item{Kind: api.KindProject, Name: "web", Action: ActionUpdate, Spec: api.ProjectSpec{FirewallPolicies: keep}}
	}
	declared := map[config.Key]*config.Object{pk: {Kind: api.KindProject, Name: "web"}}
	for _, tc := range []struct {
		name    string
		deletes []Item
		work    []Item
		desired map[config.Key]*config.Object
		want    string // per policy: d (delete), u (delete with Unmandate), b (blocked)
	}{
		{"undeclared project deleted, two mandatory policies", []Item{polDel("base"), polDel("extra"), projDel(ActionDelete)}, nil, nil, "uu"},
		{"undeclared project blocked", []Item{polDel("base"), polDel("extra"), projDel(ActionBlocked)}, nil, nil, "bb"},
		{"project the fleet does not manage", []Item{polDel("base"), polDel("extra"), projDel(ActionUnmanaged)}, nil, nil, "bb"},
		{"project not in the plan's deletes", []Item{polDel("base"), polDel("extra")}, nil, nil, "bb"},
		{"declared project updated without them", []Item{polDel("base"), polDel("extra")}, []Item{update()}, declared, "dd"},
		{"declared project updated keeping one", []Item{polDel("base"), polDel("extra")}, []Item{update("extra")}, declared, "db"},
		{"declared project that matches (live drift)", []Item{polDel("base"), polDel("extra")}, []Item{{Kind: api.KindProject, Name: "web", Action: ActionMatch}}, declared, "bb"},
		{"declared project refused", []Item{polDel("base"), polDel("extra")}, []Item{{Kind: api.KindProject, Name: "web", Action: ActionRefuse}}, declared, "bb"},
		{"declared project in error", []Item{polDel("base"), polDel("extra")}, []Item{{Kind: api.KindProject, Name: "web", Action: ActionError}}, declared, "bb"},
	} {
		mandatoryPolicies(tc.deletes, tc.work, live, tc.desired)
		var got strings.Builder
		for _, d := range tc.deletes {
			if d.Kind == api.KindProject {
				if d.LiveUUID != "u1" || d.LiveGeneration != 4 {
					t.Errorf("%s: the project's delete lost the identity the plan saw: %+v", tc.name, d)
				}
				continue
			}
			switch {
			case d.Action == ActionBlocked && !d.Unmandate && len(d.Dangers) == 0 && strings.Contains(d.Details[0], "mandatory policy of project web"):
				got.WriteString("b")
			case d.Action == ActionDelete && d.Unmandate:
				got.WriteString("u")
			case d.Action == ActionDelete:
				got.WriteString("d")
			default:
				got.WriteString("?")
			}
		}
		if got.String() != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got.String(), tc.want)
		}
	}
}
