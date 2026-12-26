package fake

import (
	"encoding/json"

	"jailops.net/jailops/sdk/api"
)

// The fake keeps what a recipe applied to a jail, step by step, so that a second apply of the same step is unchanged
// and a dry run says so, as a daemon does. It reads no jail: "done" is the memory of the fake.

// ApplyCall is one request of POST /api/v1/jails/{name}/apply.
type ApplyCall struct {
	Project, Jail string
	Req           api.ApplyRequest
}

type applyFault struct {
	step int
	msg  string
}

type fakeApply struct {
	done  map[string]map[string]bool // jail key -> steps done
	fault map[string]applyFault      // jail key -> the next real apply fails at a step
	unmet map[string]string          // jail key -> the requirements of a real apply are not met (the text is the hint)
	calls []ApplyCall
}

// SeedApplyFailure makes the next real apply of a recipe to the jail fail at step (counted from 0, the steps before it
// are done, as a daemon leaves them), once. An empty msg removes a failure that has not happened yet.
func (s *Server) SeedApplyFailure(project, jail string, step int, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := project + "/" + jail
	if s.apply.fault == nil {
		s.apply.fault = map[string]applyFault{}
	}
	if msg == "" {
		delete(s.apply.fault, k)
		return
	}
	s.apply.fault[k] = applyFault{step, msg}
}

// SeedUnmetRequirement makes a real apply of a recipe with requirements to the jail fail with requirement_failed before
// any step, until it is called again with an empty hint.
func (s *Server) SeedUnmetRequirement(project, jail, hint string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := project + "/" + jail
	if s.apply.unmet == nil {
		s.apply.unmet = map[string]string{}
	}
	if hint == "" {
		delete(s.apply.unmet, k)
		return
	}
	s.apply.unmet[k] = hint
}

// SeedApplyDrift forgets what was applied to the jail: a person changed it, and a dry run finds every step to change.
func (s *Server) SeedApplyDrift(project, jail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.apply.done, project+"/"+jail)
}

// ApplyCalls returns the apply requests that ran, in the order their operations ran: one is recorded when its operation runs,
// after the refusals of a Linux jail and of a jail that is not running, so a test of a request with --no-wait waits for the
// operation (op wait) before it counts.
func (s *Server) ApplyCalls() []ApplyCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]ApplyCall(nil), s.apply.calls...)
}

// stepKey identifies a step by its content.
func stepKey(st api.RecipeStep) string {
	b, _ := json.Marshal(st)
	return string(b)
}
