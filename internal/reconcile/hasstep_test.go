package reconcile

import (
	"testing"

	"jailops.net/jailops/internal/render"
)

// A step of the link is the jail's when it does the same thing, field by field; its description is documentation and
// can be the same for steps that differ.
func TestHasStepComparesWhatAStepDoes(t *testing.T) {
	s := render.Step{Op: render.OpAddHostRoute, Phase: render.PhaseHost, Iface: "jo0a", Arg: "10.20.0.10/32"}
	j := JailDesired{Attach: [][]render.Step{{s}}}
	if !hasStep(j, 0, s) {
		t.Fatal("the same step was not found")
	}
	for _, other := range []render.Step{
		{Op: render.OpAddHostRoute, Iface: "jo0a", Arg: "10.20.0.10/32"},                                     // another phase
		{Op: render.OpAddHostRoute, Phase: render.PhaseHost, Iface: "jo0a", Arg: "10.20.0.10/32", Arg2: "b"}, // another second argument
	} {
		if other.Describe() != s.Describe() {
			t.Fatalf("the case does not test what it says: %q", other.Describe())
		}
		if hasStep(JailDesired{Attach: [][]render.Step{{other}}}, 0, s) {
			t.Fatalf("%+v was taken for %+v", other, s)
		}
	}
	if hasStep(j, 1, s) {
		t.Fatal("a step was found on an attachment the jail does not have")
	}
}
