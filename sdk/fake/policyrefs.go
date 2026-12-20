package fake

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"jailops.net/jailops/sdk/api"
)

// The references to firewall policies, as the daemon checks them: a jail and a profile name policies that exist and
// are not mandatory, a policy that a jail or a profile names is neither deleted nor made mandatory, and every refusal
// names who holds the policy.

// policyHolders are the names that hold a policy of a project apart from the project's mandatory list. s.mu is held.
type policyHolders struct {
	own, viaProfile, profiles, hostProfiles []string
}

func (h policyHolders) none() bool {
	return len(h.own)+len(h.viaProfile)+len(h.profiles)+len(h.hostProfiles) == 0
}

func (s *Server) policyHolders(project, name string) policyHolders {
	var h policyHolders
	for _, j := range s.projectJails(project) {
		switch {
		case slices.Contains(j.Spec.Firewall.Policies, name):
			h.own = append(h.own, j.Metadata.Name)
		default:
			eff, _ := api.ExpandedConfig(j.Spec, s.profilesFor(project, j.Spec.Profiles))
			if slices.Contains(eff.Firewall.Policies, name) {
				h.viaProfile = append(h.viaProfile, j.Metadata.Name)
			}
		}
	}
	for _, p := range s.profiles.items {
		if !slices.Contains(profilePolicies(p.Spec), name) {
			continue
		}
		switch p.Metadata.Project {
		case project:
			h.profiles = append(h.profiles, p.Metadata.Name)
		case api.HostProfileProject:
			h.hostProfiles = append(h.hostProfiles, p.Metadata.Name)
		}
	}
	for _, l := range [][]string{h.own, h.viaProfile, h.profiles, h.hostProfiles} {
		sort.Strings(l)
	}
	return h
}

func profilePolicies(p api.ProfileSpec) []string {
	var out []string
	for _, x := range strings.Split(p.Config["firewall.policies"], ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func (h policyHolders) describe() string {
	plural := func(one string, n []string) string {
		if len(n) > 1 {
			one += "s"
		}
		return one + " " + strings.Join(n, ", ")
	}
	var parts []string
	if len(h.own) > 0 {
		parts = append(parts, "attached to "+plural("jail", h.own))
	}
	if len(h.profiles) > 0 {
		parts = append(parts, "named by "+plural("profile", h.profiles))
	}
	if len(h.hostProfiles) > 0 {
		parts = append(parts, "named by host-level "+plural("profile", h.hostProfiles))
	}
	out := strings.Join(parts, " and ")
	if len(h.viaProfile) > 0 {
		verb := " gets"
		if len(h.viaProfile) > 1 {
			verb = " get"
		}
		out += " (" + plural("jail", h.viaProfile) + verb + " it from a profile)"
	}
	return out
}

func (h policyHolders) hint(policy string) string {
	var steps []string
	if len(h.own) > 0 {
		steps = append(steps, fmt.Sprintf("jailops firewall policy detach %s %s", policy, strings.Join(h.own, " ")))
	}
	for _, p := range h.profiles {
		steps = append(steps, "jailops profile edit "+p)
	}
	for _, p := range h.hostProfiles {
		steps = append(steps, "jailops profile edit "+p+" --project host")
	}
	return "take it out of each list first: " + strings.Join(steps, "; ")
}

// checkPolicyNames checks the policies a jail (name, empty for a new one) or a profile (from, unless it is "jail" or
// empty) names in a project. s.mu is held.
func (s *Server) checkPolicyNames(project, name string, policies []string, from string) *api.Error {
	viaProfile := from != "" && from != "jail"
	p := s.project(project)
	for _, pn := range policies {
		if s.policies.items[s.policies.keyIn(project, pn)] == nil {
			if viaProfile {
				return api.Errorf(api.CodeNotFound, "firewall policy %q of profile %s does not exist in project %s", pn, from, project).
					WithHint(fmt.Sprintf("create the policy (jailops firewall policy create %s), or take it out of the profile (jailops profile edit %s)", pn, from))
			}
			continue // the fake does not check that a jail's own policies exist
		}
		if p == nil || !slices.Contains(p.Spec.FirewallPolicies, pn) {
			continue
		}
		if viaProfile {
			return api.Errorf(api.CodeInvalid, "firewall policy %q of profile %s is a mandatory policy of project %s: it is rendered for every jail already", pn, from, project).
				WithHint("take it out of the profile: jailops profile edit " + from)
		}
		hint := "name policies of the jail's own, which add to it"
		if name != "" {
			hint = fmt.Sprintf("the mandatory policies are rendered first for every jail; take it out of the jail's own list: jailops firewall policy detach %s %s", pn, name)
		}
		return api.Errorf(api.CodeInvalid, "firewall policy %q is a mandatory policy of project %s: it is rendered for every jail already", pn, project).WithHint(hint)
	}
	return nil
}

// checkJailPolicies checks the policies of a jail's effective spec. s.mu is held.
func (s *Server) checkJailPolicies(j, old *api.Jail) *api.Error {
	eff, src := api.ExpandedConfig(j.Spec, s.profilesFor(j.Metadata.Project, j.Spec.Profiles))
	name := j.Metadata.Name
	if old == nil {
		name = ""
	}
	return s.checkPolicyNames(j.Metadata.Project, name, eff.Firewall.Policies, src["firewall.policies"])
}

// checkMandatoryNew refuses a policy that becomes mandatory while a jail or a profile names it. s.mu is held.
func (s *Server) checkMandatoryNew(p, old *api.Project) *api.Error {
	for _, pn := range p.Spec.FirewallPolicies {
		if old != nil && slices.Contains(old.Spec.FirewallPolicies, pn) {
			continue
		}
		if h := s.policyHolders(p.Metadata.Name, pn); !h.none() {
			return api.Errorf(api.CodePreconditionFailed, "firewall policy %q cannot be made mandatory while it is %s", pn, h.describe()).
				WithHint(h.hint(pn) + "; then make it mandatory")
		}
	}
	return nil
}

// policyDeleteCheck refuses to delete a policy that a jail or a profile names. s.mu is held. (The fake lets a mandatory
// policy go, which the fleet tests of a project's deletion rely on.)
func (s *Server) policyDeleteCheck(pol *api.FirewallPolicy) *api.Error {
	project, name := pol.Metadata.Project, pol.Metadata.Name
	if h := s.policyHolders(project, name); !h.none() {
		return api.Errorf(api.CodeBusy, "firewall policy %q is %s", name, h.describe()).WithHint(h.hint(name))
	}
	return nil
}
