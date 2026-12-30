package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"jailops.net/jailops/internal/validate"
	"jailops.net/jailops/sdk/api"
)

// Profiles (design 8.3) are reusable sets of configuration keys and devices.
// A project's profiles live in the project; the profiles of the reserved
// project "host" are visible from every project and written by global
// administrators only. A jail names profiles in order; ExpandedConfig merges
// them with the jail's own keys.

func profToAPI(o object[api.ProfileSpec]) api.Profile {
	return api.Profile{Metadata: o.Meta, Spec: o.Spec}
}

// profileProject resolves the project of a profile request: an ordinary
// project the caller may use, or the host-level pseudo project, which anyone
// with a scope may read and only a global admin may write.
func (s *Service) profileProject(ctx context.Context, write bool) (string, error) {
	a := ActorFrom(ctx)
	if !a.HasScope() {
		return "", api.Errorf(api.CodeForbidden, "this identity has no projects and is not global")
	}
	if ProjectFrom(ctx) == api.HostProfileProject {
		if write && !a.Global {
			return "", api.Errorf(api.CodeForbidden, "host-level profiles are managed by a global administrator")
		}
		return api.HostProfileProject, nil
	}
	p, err := s.access(ctx)
	if err != nil {
		return "", err
	}
	return p.Meta.Name, nil
}

func (s *Service) checkProfile(name string, spec api.ProfileSpec) error {
	if err := validate.Name("name", name); err != nil {
		return err
	}
	return api.ValidateProfile(spec)
}

// ListProfiles lists the profiles of the request's project.
func (s *Service) ListProfiles(ctx context.Context, labels map[string]string) ([]api.Profile, error) {
	proj, err := s.profileProject(ctx, false)
	if err != nil {
		return nil, err
	}
	objs, err := s.profKind.p(proj).list()
	if err != nil {
		return nil, err
	}
	out := []api.Profile{}
	for _, o := range objs {
		if MatchLabels(o.Meta.Labels, labels) {
			out = append(out, profToAPI(o))
		}
	}
	return out, nil
}

// GetProfile returns one profile.
func (s *Service) GetProfile(ctx context.Context, name string) (api.Profile, error) {
	proj, err := s.profileProject(ctx, false)
	if err != nil {
		return api.Profile{}, err
	}
	o, err := s.profKind.p(proj).get(name)
	return profToAPI(o), err
}

// CreateProfile stores a profile.
func (s *Service) CreateProfile(ctx context.Context, in api.Profile) (api.Profile, error) {
	proj, err := s.profileProject(ctx, true)
	if err != nil {
		return api.Profile{}, err
	}
	if err := bodyProject(proj, in.Metadata.Project); err != nil {
		return api.Profile{}, err
	}
	ks := s.profKind.p(proj)
	if err := ks.notTaken(in.Metadata.Name); err != nil {
		return api.Profile{}, err
	}
	if err := s.noShadow(proj, in.Metadata.Name); err != nil {
		return api.Profile{}, err
	}
	if err := s.checkProfile(in.Metadata.Name, in.Spec); err != nil {
		return api.Profile{}, err
	}
	if err := s.checkProfilePolicies(proj, in.Metadata.Name, in.Spec); err != nil {
		return api.Profile{}, err
	}
	if err := s.checkProfileSealed(proj, in.Spec); err != nil {
		return api.Profile{}, err
	}
	if err := s.profileAdmin(ctx, in.Spec); err != nil {
		return api.Profile{}, err
	}
	o, err := ks.create(ctx, in.Metadata, in.Spec)
	return profToAPI(o), err
}

// checkProfilePolicies checks the firewall policies a profile of a project names as a jail's are checked: each exists in
// the project and is not mandatory there. A host-level profile names the policies of whichever project its jail is in:
// readmitProfile checks them for each jail that uses it, and a jail that takes it up later is checked when it does.
func (s *Service) checkProfilePolicies(project, name string, spec api.ProfileSpec) error {
	if err := validate.PolicyNames("firewall.policies", configList(spec.Config["firewall.policies"])); err != nil {
		return err
	}
	if project == api.HostProfileProject {
		return nil
	}
	return s.checkPolicyNames(project, "", configList(spec.Config["firewall.policies"]), name)
}

// profileAdmin refuses admin-only keys (device nodes) to a caller below the admin role.
func (s *Service) profileAdmin(ctx context.Context, spec api.ProfileSpec) error {
	for k := range spec.Config {
		if ck, _, ok := api.ConfigKeyFor(k); ok && ck.Admin && !ActorFrom(ctx).Perm.Satisfies(api.PermAdmin) {
			return api.Errorf(api.CodeForbidden, "%s needs the admin role", k)
		} else if ok && ck.Global {
			if err := requireGlobalForForward(ctx, k); err != nil {
				return err
			}
		}
	}
	return nil
}

// UpdateProfile replaces a profile.
func (s *Service) UpdateProfile(ctx context.Context, name string, in api.Profile, expect int64) (api.Profile, error) {
	proj, err := s.profileProject(ctx, true)
	if err != nil {
		return api.Profile{}, err
	}
	if in.Metadata.Name != "" && in.Metadata.Name != name {
		return api.Profile{}, renameByAction("profile", "profiles")
	}
	if err := bodyProject(proj, in.Metadata.Project); err != nil {
		return api.Profile{}, err
	}
	ks := s.profKind.p(proj)
	if !ks.exists(name) {
		return api.Profile{}, notFound("profile", name)
	}
	if err := s.checkProfile(name, in.Spec); err != nil {
		return api.Profile{}, err
	}
	if err := s.checkProfilePolicies(proj, name, in.Spec); err != nil {
		return api.Profile{}, err
	}
	// what readmitProfile would check for each jail follows from this: the jails of a project profile are of its
	// project, and a host profile's values open in every project
	if err := s.checkProfileSealed(proj, in.Spec); err != nil {
		return api.Profile{}, err
	}
	if err := s.profileAdmin(ctx, in.Spec); err != nil {
		return api.Profile{}, err
	}
	if err := s.readmitProfile(ctx, proj, name, in.Spec); err != nil {
		return api.Profile{}, err
	}
	o, err := ks.update(ctx, name, expect, in.Metadata.Labels, &in.Metadata.ManagedBy, in.Spec)
	if err == nil {
		s.kick()
	}
	return profToAPI(o), err
}

// PatchProfile applies a merge patch.
func (s *Service) PatchProfile(ctx context.Context, name string, patch map[string]any, expect int64) (api.Profile, error) {
	cur, err := s.GetProfile(ctx, name)
	if err != nil {
		return cur, err
	}
	if expect != AnyGeneration && expect != cur.Metadata.Generation {
		return cur, api.Errorf(api.CodePreconditionFailed, "profile %q changed: current generation is %d", name, cur.Metadata.Generation)
	}
	var out api.Profile
	if err := MergePatch(cur, patch, &out); err != nil {
		return out, err
	}
	return s.UpdateProfile(ctx, name, out, cur.Metadata.Generation)
}

// DeleteProfile removes a profile no jail uses.
func (s *Service) DeleteProfile(ctx context.Context, name string, expect int64) error {
	proj, err := s.profileProject(ctx, true)
	if err != nil {
		return err
	}
	ks := s.profKind.p(proj)
	if !ks.exists(name) {
		return notFound("profile", name)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.jails {
		if (proj == api.HostProfileProject || e.jail.Metadata.Project == proj) && slices.Contains(e.jail.Spec.Profiles, name) {
			return api.Errorf(api.CodeBusy, "profile %q is used by jail %q", name, jailDisplay(e.jail.Metadata.Project, e.jail.Metadata.Name))
		}
	}
	return ks.delete(ctx, name, expect)
}

// noShadow refuses a project profile that carries the name of a host-level one: the project's own profile is
// resolved first, so it would silently replace what the administrator defined for every project.
func (s *Service) noShadow(project, name string) error {
	if project != api.HostProfileProject && s.profKind.p(api.HostProfileProject).exists(name) {
		return api.Errorf(api.CodeAlreadyExists, "a host-level profile %q exists; a project profile cannot take its name", name)
	}
	return nil
}

// readmitProfile runs the checks a jail passes at creation again for every jail that uses the profile being
// changed, with the new contents: a profile edit must not give a jail what its project was never granted
// (a network, device nodes, a published port) nor a spec that no longer validates.
func (s *Service) readmitProfile(ctx context.Context, proj, name string, spec api.ProfileSpec) error {
	s.mu.RLock()
	type user struct {
		key  string
		jail api.Jail
	}
	var users []user
	for k, e := range s.jails {
		if (proj == api.HostProfileProject || e.jail.Metadata.Project == proj) && slices.Contains(e.jail.Spec.Profiles, name) {
			users = append(users, user{k, e.jail})
		}
	}
	s.mu.RUnlock()
	newEff := map[string]api.JailSpec{} // what each jail would run with, for the checks that look at them together
	for _, u := range users {
		j := u.jail
		var profs []api.Profile
		for _, n := range j.Spec.Profiles {
			if n == name {
				profs = append(profs, api.Profile{Metadata: api.ObjectMeta{Name: n}, Spec: spec})
				continue
			}
			ps, err := s.resolveProfiles(j.Metadata.Project, []string{n})
			if err != nil {
				return err
			}
			profs = append(profs, ps...)
		}
		own := j.Spec
		own.Network = append([]api.NetworkAttach(nil), own.Network...)
		eff, src := api.ExpandedConfig(own, profs)
		who := jailDisplay(j.Metadata.Project, j.Metadata.Name)
		if err := validate.JailSpec(j.Metadata.Name, eff); err != nil {
			return api.Errorf(api.CodeInvalid, "jail %q would no longer be valid: %v", who, err)
		}
		// the policies the profiles give the jail exist in the jail's project and are not mandatory there (a host-level
		// profile is checked here only, for each project it reaches): the list of this profile, or the one of an earlier
		// profile that the edit uncovers
		if from := src["firewall.policies"]; from != "" && from != "jail" && (from == name || !slices.Equal(eff.Firewall.Policies, s.effective(j).Firewall.Policies)) {
			if err := s.checkPolicyNames(j.Metadata.Project, "", eff.Firewall.Policies, from); err != nil {
				var ae *api.Error
				if errors.As(err, &ae) {
					c := *ae
					c.Message = fmt.Sprintf("jail %q would no longer be rendered: %s", who, ae.Message)
					return &c
				}
				return err
			}
		}
		po, err := s.projKind.get(j.Metadata.Project)
		if err != nil {
			return err
		}
		for _, nd := range eff.Network {
			if _, ok := specGrantsNetwork(po.Spec, nd.Network); !ok && nd.Network != "" {
				return api.Errorf(api.CodeForbidden, "jail %q would attach network %q, which project %q was not granted", who, nd.Network, j.Metadata.Project).
					WithHint(fmt.Sprintf("a network belongs to the host, and a project may use it only after a grant, even for a global admin: jailops network grant %s --project %s", nd.Network, j.Metadata.Project))
			}
		}
		if len(eff.Devfs) > 0 && len(j.Spec.Devfs) == 0 && !ActorFrom(ctx).Perm.Satisfies(api.PermAdmin) {
			return api.Errorf(api.CodeForbidden, "jail %q would gain device nodes, which needs the admin role", who)
		}
		// bpf and dri reach past the project (the jail's link frames, the host's shared GPU): a profile that newly grants
		// one to a jail is a global administrator's to apply, as it is on the jail itself.
		if added := addedSensitiveDevices(s.effective(j).Devfs, eff.Devfs); len(added) > 0 && !isGlobalAdmin(ActorFrom(ctx)) {
			return api.Errorf(api.CodeForbidden, "jail %q would gain the %s device, which a global administrator only grants", who, strings.Join(added, ", ")).
				WithHint("bpf can read the frames of the jail's link and dri is the host's shared GPU: both reach past the project")
		}
		// a policy with a raw PF fragment that the profile newly gives the jail is a global administrator's to attach,
		// as it is on the jail itself (admit)
		if !isGlobalAdmin(ActorFrom(ctx)) {
			had := s.effective(j).Firewall.Policies
			for _, n := range eff.Firewall.Policies {
				if slices.Contains(had, n) {
					continue
				}
				if o, perr := s.polKind.p(j.Metadata.Project).get(n); perr == nil && o.Spec.Raw != "" {
					return api.Errorf(api.CodeForbidden, "jail %q would get firewall policy %q, which carries a raw PF fragment: attaching it is a global administrator's", who, n).
						WithHint("raw pf text is the host administrator's; a policy of plain rules does not need this")
				}
			}
		}
		// the volumes the profile gives the jail pass what a volume attached to the jail itself passes
		was := s.effective(j).Volumes
		if err := s.hostDirAdmission(ctx, j.Metadata.Project, eff.Volumes, was); err != nil {
			return err
		}
		for _, v := range eff.Volumes {
			if slices.ContainsFunc(was, func(w api.VolumeAttach) bool { return w.Name == v.Name }) {
				continue
			}
			if _, err := s.volKind.p(j.Metadata.Project).get(v.Name); err != nil {
				return api.Errorf(api.CodeNotFound, "jail %q would attach volume %q, which does not exist in project %q", who, v.Name, j.Metadata.Project).
					WithHint("jailops volume create " + v.Name)
			}
		}
		// the forwards the profile gives the jail pass what an exposure of the jail itself passes: a port of the host is a
		// global administrator's, never one the host needs, never one another jail has
		if s.forwardsChange(u.key, s.effective(j), eff) {
			if err := requireGlobalForForward(ctx, "forwarding a host port into a jail"); err != nil {
				return err
			}
		}
		if err := s.checkExposeForwards(ctx, "jail "+who, eff); err != nil {
			return err
		}
		if err := s.checkExposeConflicts(u.key, eff); err != nil {
			return err
		}
		newEff[u.key] = eff
	}
	return s.checkProfileTogether(newEff)
}

// checkProfileTogether runs the checks that depend on all the jails a profile edit changes at once: an encrypted
// volume the profile gives to two jails is shared, and the limits it gives them together can pass the project's quotas.
func (s *Service) checkProfileTogether(newEff map[string]api.JailSpec) error {
	keys := make([]string, 0, len(newEff))
	for k := range newEff {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()
	usages := map[string]usage{}
	for _, k := range keys {
		proj, _ := validate.SplitQualified(k)
		eff := newEff[k]
		for _, v := range eff.Volumes {
			if o, err := s.volKind.p(proj).get(v.Name); err == nil && o.Spec.Encrypted {
				if other := s.otherUserOfVolume(proj, k, v.Name, newEff); other != "" {
					return encryptedSharedErr(v.Name, other)
				}
			}
		}
		po, err := s.projKind.get(proj)
		if err != nil {
			return err
		}
		u, ok := usages[proj]
		if !ok {
			u = s.usageWithoutLocked(proj, newEff)
		}
		if err := s.checkQuota(po, eff, u, false); err != nil {
			return err
		}
		u.add(eff)
		usages[proj] = u
	}
	return nil
}

// resolveProfiles loads the named profiles of a project, the project's own
// before the host-level one of the same name.
func (s *Service) resolveProfiles(project string, names []string) ([]api.Profile, error) {
	var out []api.Profile
	for _, n := range names {
		o, err := s.profKind.p(project).get(n)
		if err != nil {
			if o, err = s.profKind.p(api.HostProfileProject).get(n); err != nil {
				return nil, notFound("profile", n)
			}
		}
		out = append(out, profToAPI(o))
	}
	return out, nil
}

// effective returns the spec a jail runs with: its own, merged with its
// profiles. A profile that has disappeared is skipped (the jail keeps
// running; a doctor check reports it).
func (s *Service) effective(j api.Jail) api.JailSpec {
	eff, _ := api.ExpandedConfig(j.Spec, s.profilesOf(j.Metadata.Project, j.Spec.Profiles))
	return eff
}

// profilesOf loads the profiles a jail of project names that exist, in its order (see effective).
func (s *Service) profilesOf(project string, names []string) []api.Profile {
	var profs []api.Profile
	for _, n := range names {
		if o, err := s.profKind.p(project).get(n); err == nil {
			profs = append(profs, profToAPI(o))
		} else if o, err := s.profKind.p(api.HostProfileProject).get(n); err == nil {
			profs = append(profs, profToAPI(o))
		}
	}
	return profs
}

// validateJail validates the effective spec of a jail, so a device that a
// profile completes (a network name) is judged as the jail will run.
func (s *Service) validateJail(project, name string, own api.JailSpec) error {
	profs, err := s.resolveProfiles(project, own.Profiles)
	if err != nil {
		return err
	}
	own.Network = append([]api.NetworkAttach(nil), own.Network...)
	api.NormalizeDevices(&own)
	eff, _ := api.ExpandedConfig(own, profs)
	for i := range eff.Network {
		if eff.Network[i].Network == "" {
			eff.Network[i].Network = "profile-network" // a profile that names no network is checked as if it did; admission of a jail refuses one without a network
		}
	}
	return validate.JailSpec(name, eff)
}

// checkExposeConflicts rejects a jail whose published host port another jail, of any project, already forwards, and a
// jail that forwards one host port twice.
func (s *Service) checkExposeConflicts(self string, eff api.JailSpec) error {
	mine := map[string]string{}
	for _, f := range s.forwardsOf(self, eff) {
		if other, dup := mine[f.key]; dup {
			return api.Errorf(api.CodeAlreadyExists, "%s forwards host port %s as %s does", f.source, hostPortOf(f.key), other).
				WithHint("give one of them another port: --host-port N")
		}
		mine[f.key] = f.source
	}
	return s.checkForwardClash(self, eff)
}

// portClash reports whether two keys proto/host/port overlap.
func portClash(a, b string) bool {
	var pa, ha, na, pb, hb, nb string
	if _, err := fmt.Sscanf(a, "%s", &pa); err != nil {
		return false
	}
	split := func(k string) (p, h, n string) {
		first := indexByte(k, '/')
		last := lastIndexByte(k, '/')
		return k[:first], k[first+1 : last], k[last+1:]
	}
	pa, ha, na = split(a)
	pb, hb, nb = split(b)
	return pa == pb && na == nb && (ha == hb || ha == "" || hb == "")
}

func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}

func lastIndexByte(s string, c byte) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == c {
			return i
		}
	}
	return -1
}

// ---- expanded view and config changes ----

// ExpandedJail is a jail with its profiles merged and where each key came from.
func (s *Service) ExpandedJail(ctx context.Context, name string) (api.JailExpanded, error) {
	j, err := s.GetJail(ctx, name)
	if err != nil {
		return api.JailExpanded{}, err
	}
	profs, _ := s.resolveProfiles(j.Metadata.Project, j.Spec.Profiles)
	eff, src := api.ExpandedConfig(j.Spec, profs)
	out := j
	out.Spec = eff
	return api.JailExpanded{Jail: out, Sources: src}, nil
}

// ConfigResult is the result of a configuration change.
type ConfigResult struct {
	api.Jail
	// RestartRequired lists the keys whose change takes effect at the next
	// start. The daemon never restarts a jail on its own.
	RestartRequired []string `json:"restart_required"`
	// Restarted is true when the request asked for the restart and it was done.
	Restarted bool `json:"restarted,omitempty"`
}

// ConfigureJail applies keys to a jail's own spec as an operation. A change
// that needs a restart is reported in the result; restart is an explicit
// request and only then is a running jail restarted.
func (s *Service) ConfigureJail(ctx context.Context, name string, ch api.ConfigChange, restart bool) (api.Operation, error) {
	if err := s.requireHost("jails"); err != nil {
		return api.Operation{}, err
	}
	p, key, err := s.jailRef(ctx, name)
	if err != nil {
		return api.Operation{}, err
	}
	if _, err := s.getByKey(ctx, key); err != nil {
		return api.Operation{}, err
	}
	for k := range ch.Set {
		if ck, _, ok := api.ConfigKeyFor(k); ok && ck.Admin && !ActorFrom(ctx).Perm.Satisfies(api.PermAdmin) {
			return api.Operation{}, api.Errorf(api.CodeForbidden, "%s needs the admin role", k)
		} else if ok && ck.Global {
			if err := requireGlobalForForward(ctx, k); err != nil {
				return api.Operation{}, err
			}
		}
	}
	pre, err := s.jailSnapshot(key)
	if err != nil {
		return api.Operation{}, notFound("jail", name)
	}
	had := scheduledBaseUpgrade(pre.Spec)
	if _, err := api.ApplyChangeWith(&pre.Spec, ch, s.profilesOf(p.Meta.Name, pre.Spec.Profiles)); err != nil {
		return api.Operation{}, err
	}
	// refused before the operation, as admit refuses it in the update path
	if scheduledBaseUpgrade(pre.Spec) && !had && !isGlobalAdmin(ActorFrom(ctx)) {
		return api.Operation{}, errScheduledBaseUpgrade()
	}
	nlocks := s.netLocksEff(p.Meta.Name, pre.Spec)
	return s.Submit(ctx, OpSpec{
		Action: api.OpJailConfigure, Description: "Configure jail " + name, Locks: []string{jailLock(key), anchorLock(key)}, Project: p.Meta.Name,
		Resources: map[string][]string{"jails": {"/api/v1/jails/" + name}},
		Run: func(ctx context.Context, h *OpHandle) (any, error) {
			cur, err := s.jailSnapshot(key)
			if err != nil {
				return nil, notFound("jail", name)
			}
			spec := cur.Spec
			keys, err := api.ApplyChangeWith(&spec, ch, s.profilesOf(p.Meta.Name, spec.Profiles))
			if err != nil {
				return nil, err
			}
			cur.Spec = spec
			// The update path validates, admits and writes the record. Its own
			// jail lock was taken by this operation, so call the unlocked part.
			unlockNets, err := s.locks.lockPatient(ctx, "configure "+name, nlocks...)
			if err != nil {
				return nil, err
			}
			_, err = s.updateLocked(ctx, p, key, name, cur, AnyGeneration)
			unlockNets()
			if err != nil {
				return nil, err
			}
			res := ConfigResult{RestartRequired: keys}
			if res.RestartRequired == nil {
				res.RestartRequired = []string{}
			}
			now, _ := s.getByKey(ctx, key)
			if restart && len(keys) > 0 && now.Status.Power == api.PowerRunning {
				_ = h.Bind("stop/"+key, &opRequest{Kind: "stop", Jail: key})
				if err := s.life.StopJail(ctx, key); err != nil {
					return nil, err
				}
				_ = h.Bind("start/"+key, &opRequest{Kind: "start", Jail: key})
				if err := s.life.StartJail(ctx, key); err != nil {
					return nil, err
				}
				res.Restarted = true
				s.emitIn(ctx, p.Meta.Name, "jail-restarted", "/api/v1/jails/"+name)
			}
			res.Jail, _ = s.getByKey(ctx, key)
			return res, nil
		},
	})
}

// netLocksEff locks the networks of the effective spec of a jail.
func (s *Service) netLocksEff(project string, own api.JailSpec) []string {
	profs, _ := s.resolveProfiles(project, own.Profiles)
	own.Network = append([]api.NetworkAttach(nil), own.Network...)
	eff, _ := api.ExpandedConfig(own, profs)
	return netLocks(eff)
}
