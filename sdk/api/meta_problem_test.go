package api

import "testing"

// A condition whose True is the fault (an upgrade that did not finish, a root suspected of an attack, a root layout this
// release does not run) is a problem when True, as every other condition is when it is not True.
func TestConditionProblem(t *testing.T) {
	for _, tc := range []struct {
		c    Condition
		want bool
	}{
		{Condition{Type: "Ready", Status: ConditionTrue}, false},
		{Condition{Type: "Ready", Status: ConditionFalse, Reason: ConditionStopped}, false},
		{Condition{Type: "Healthy", Status: ConditionFalse}, true},
		{Condition{Type: "UpgradeIncomplete", Status: ConditionTrue, Reason: "Interrupted"}, true},
		{Condition{Type: "SuspectedCompromised", Status: ConditionTrue}, true},
		{Condition{Type: ConditionUnsupportedLayout, Status: ConditionTrue}, true},
	} {
		if got := tc.c.Problem(); got != tc.want {
			t.Errorf("%+v: %v, want %v", tc.c, got, tc.want)
		}
	}
}
