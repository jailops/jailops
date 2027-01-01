// Package plan compares the fleet repository with the live hosts and decides
// what a sync would do. Planning only reads: it lists objects through the SDK
// and never writes.
//
// Rules baked in:
//
//   - Only objects marked managed_by: sync:<fleet-id> are ever changed or
//     deleted. An object that exists under the same name but is not owned
//     is a refusal, never an update.
//   - Objects on a host that the repository does not declare are reported
//     as owned-but-absent (deletable with --prune) or unmanaged (never
//     touched).
//   - Every object sync writes carries a spec hash label, so a declaration
//     that changed is applied even when the change is a removed field that
//     the live object has already defaulted.
package plan

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"jailops.net/jailops/internal/fleet/config"
	"jailops.net/jailops/internal/fleet/model"
	"jailops.net/jailops/internal/fleet/secrets"
	"jailops.net/jailops/sdk"
	"jailops.net/jailops/sdk/api"
)

// HashLabel records the hash of the declared spec on every object sync writes.
const HashLabel = config.SyncLabelPrefix + "hash"

// Action is what the plan does with one object.
type Action string

// Plan actions.
const (
	ActionCreate Action = "create"
	ActionUpdate Action = "update"
	ActionMatch  Action = "match"
	// ActionDelete: owned by this fleet, no longer declared. Applied with --prune.
	ActionDelete Action = "delete"
	// ActionRefuse: declared, but a live object of that name is not owned by this fleet.
	ActionRefuse Action = "refuse"
	// ActionUnmanaged: live, not declared, not owned. Never touched.
	ActionUnmanaged Action = "unmanaged"
	// ActionBlocked: owned and undeclared, but cannot be deleted: a project
	// that still holds objects this plan does not delete, or a firewall policy
	// its project names as mandatory while the project stays.
	ActionBlocked Action = "blocked"
	// ActionError: the object cannot be planned (unsupported kind, secret missing).
	ActionError Action = "error"
)

// Item is one decision about one object on one host.
type Item struct {
	Host    string
	Kind    api.Kind
	Project string // "" for host-level kinds
	Name    string
	Action  Action
	// Details are human-readable differences, or the reason of a refusal.
	Details []string
	// Dangers make `sync --apply` refuse without --force.
	Dangers []string
	// Owner is the live object's managed_by.
	Owner string
	// LiveUUID and LiveGeneration identify the live object the plan was made for (an update or a delete): its
	// incarnation and revision. Apply changes or deletes only that object: one that was created again under the same
	// name since, or changed since, fails the item and asks for a new plan.
	LiveUUID       string
	LiveGeneration int64

	// Desired is the declaration (nil for delete and unmanaged).
	Desired *config.Object
	// Spec is the spec to send: Desired's spec, a secret reference still a stand-in
	// here; apply calls SealSecrets just before sending.
	Spec any
	// Meta is the metadata to send (name, labels, managed_by, hash label).
	Meta api.ObjectMeta
	// Build, set for a declared image with `build: true`, builds its first generation after the image is created
	// (or when the host has none yet).
	Build bool
	// Post, when set, is a second write after every other item of the host:
	// a project's mandatory firewall policy can only be set once the policy
	// exists, and the policy lives in the project.
	Post *api.ProjectSpec
	// Unmandate, on the delete of a firewall policy, first takes the policy out of its project's
	// spec.firewall_policies: the daemon deletes no policy its project mandates. The plan sets it only when it deletes
	// the project too; apply checks that project against the plan's delete item of it (UUID and generation).
	Unmandate bool
}

// Ref is "Kind/name", or "Kind/project/name" for a project-level kind.
func (i Item) Ref() string {
	if i.Project != "" {
		return fmt.Sprintf("%s/%s/%s", i.Kind, i.Project, i.Name)
	}
	return fmt.Sprintf("%s/%s", i.Kind, i.Name)
}

// ProjectHost is one host's state of a project the repository defines.
type ProjectHost struct {
	Project string
	Host    string
	State   string
	Offline bool
}

// HostError is a host that could not be planned.
type HostError struct {
	Host string
	Err  error
}

// Plan is the result of comparing the repository with the hosts.
type Plan struct {
	FleetID string
	Hosts   []string
	// HostUUIDs is the identity each host answered with when the plan was made: apply refuses a host that answers
	// with another one (an alias that now points at another machine).
	HostUUIDs map[string]string
	Items     []Item
	// Recipes are the recipes of the jails the repository declares, decided after every object of their host, in the
	// order they run.
	Recipes []RecipeItem
	Errors  []HostError
	// Warnings are what the plan could not check and says so (a host outside the plan that did not answer in time).
	Warnings []string
	// ProjectHosts shows, per fleet project and host, what the plan does.
	ProjectHosts []ProjectHost
}

// Options select what to plan.
type Options struct {
	// Hosts limits the plan to these hosts; empty means every host.
	Hosts []string
	// Manual says a person asked (plan, drift): every recipe of a running jail is looked at with a dry run now, not
	// only when drift_interval has passed.
	Manual bool
	// NoRecipes leaves the recipes out (a check that is about objects only).
	NoRecipes bool
}

// Compute reads the live state of the selected hosts and diffs it with the
// repository.
func Compute(ctx context.Context, s *Session, opt Options) *Plan {
	hosts := opt.Hosts
	if len(hosts) == 0 {
		hosts = s.Fleet.HostNames()
	}
	p := &Plan{FleetID: s.Fleet.Meta.ID, Hosts: hosts, HostUUIDs: map[string]string{}}
	for _, h := range hosts {
		items, recipes, err := planHost(ctx, s, opt, h)
		if err != nil {
			p.Errors = append(p.Errors, HostError{h, err})
			continue
		}
		if id, err := s.HostUUID(ctx, h); err == nil && id != "" {
			p.HostUUIDs[h] = id
		}
		p.Items = append(p.Items, items...)
		p.Recipes = append(p.Recipes, recipes...)
	}
	errs, warns := sameMachine(ctx, s, p)
	p.Errors, p.Warnings = append(p.Errors, errs...), append(p.Warnings, warns...)
	p.ProjectHosts = projectHosts(s.Fleet, p)
	_ = s.Checks.Save() // only a memory: a plan that cannot write it looks again next time
	return p
}

// sameMachine fails every planned host that answers with the host identity of another host entry of the repository. The
// objects this fleet owns on a machine are pruned against what the repository declares for one host name: one machine
// under two names (a copied host directory, an alias) would lose, on a prune for one name, everything declared for the
// other. The hosts outside the plan are asked too, since a plan for one host prunes that one machine: at most
// probeParallel at a time, each for at most probeTimeout. One that does not answer in time is not compared, and the plan
// says so; it cannot be planned either, so nothing is applied to it.
func sameMachine(ctx context.Context, s *Session, p *Plan) ([]HostError, []string) {
	if len(p.HostUUIDs) == 0 {
		return nil, nil
	}
	ids := map[string]string{}
	var others []string
	for _, h := range s.Fleet.HostNames() {
		if id, ok := p.HostUUIDs[h]; ok {
			ids[h] = id
		} else if !slices.Contains(p.Hosts, h) {
			others = append(others, h)
		}
	}
	var mu sync.Mutex
	var warns []string
	sem := make(chan struct{}, probeParallel)
	var wg sync.WaitGroup
	for _, h := range others {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			pctx, cancel := context.WithTimeout(ctx, probeTimeout)
			defer cancel()
			id, err := s.HostUUID(pctx, h)
			mu.Lock()
			defer mu.Unlock()
			if err != nil || id == "" {
				warns = append(warns, fmt.Sprintf("host %s did not tell its identity within %s: not compared with the planned hosts", h, probeTimeout))
				return
			}
			ids[h] = id
		}()
	}
	wg.Wait()
	sort.Strings(warns)
	byID := map[string][]string{}
	for _, h := range s.Fleet.HostNames() {
		if id := ids[h]; id != "" {
			byID[id] = append(byID[id], h)
		}
	}
	var out []HostError
	for _, h := range p.Hosts {
		names := byID[p.HostUUIDs[h]]
		if len(names) < 2 {
			continue
		}
		out = append(out, HostError{h, fmt.Errorf("hosts %s are one machine (host identity %s): a prune for one would delete what the repository declares for the other; keep one host entry for the machine",
			strings.Join(names, " and "), p.HostUUIDs[h])})
	}
	return out, warns
}

// probeParallel and probeTimeout bound the identity probes of the hosts outside a plan: a host that is down must not hold
// up a plan for another.
var (
	probeParallel = 8
	probeTimeout  = 5 * time.Second
)

func projectHosts(f *config.Fleet, p *Plan) []ProjectHost {
	inPlan := map[string]bool{}
	for _, h := range p.Hosts {
		inPlan[h] = true
	}
	bad := map[string]string{}
	for _, e := range p.Errors {
		bad[e.Host] = e.Err.Error()
	}
	var out []ProjectHost
	for _, name := range f.ProjectNames() {
		for _, h := range f.Projects[name].Hosts {
			if !inPlan[h] {
				continue
			}
			ph := ProjectHost{Project: name, Host: h, State: "unknown"}
			if why, off := bad[h]; off {
				ph.State, ph.Offline = "OFFLINE: "+why, true
			}
			for _, it := range p.Items {
				if it.Host == h && it.Kind == api.KindProject && it.Name == name {
					switch it.Action {
					case ActionMatch:
						ph.State = "in sync"
					case ActionCreate:
						ph.State = "will be created"
					case ActionUpdate:
						ph.State = "will be updated"
					case ActionRefuse:
						ph.State = "exists but is not owned by this fleet"
					case ActionError:
						ph.State = "error: " + strings.Join(it.Details, "; ")
					}
				}
			}
			out = append(out, ph)
		}
	}
	return out
}

func planHost(ctx context.Context, s *Session, opt Options, host string) ([]Item, []RecipeItem, error) {
	c, err := s.Client(ctx, host)
	if err != nil {
		return nil, nil, err
	}
	desired := map[config.Key]*config.Object{}
	for _, o := range s.Fleet.ObjectsFor(host) {
		desired[o.Key()] = o
	}
	me := s.Fleet.ManagedBy()

	// Read everything first: host-level kinds, the projects, then the
	// project-level kinds of every live project.
	live := map[config.Key]Live{}
	listed := map[api.Kind]bool{}
	var items []Item
	var projects []string
	listKind := func(ki model.KindInfo, project string) error {
		cl := ScopeClient(c, ki.Kind, project)
		ls, err := adapters[ki.Kind].List(ctx, cl)
		if err != nil {
			return fmt.Errorf("list %s: %w", ki.Dir, err)
		}
		for _, l := range ls {
			p := ""
			if ki.ProjectLevel {
				p = project
			}
			live[config.Key{Kind: ki.Kind, Project: p, Name: l.Meta.Name}] = l
		}
		return nil
	}
	for _, ki := range model.Kinds {
		if !c.Has(ki.Extension) {
			continue
		}
		if ki.ProjectLevel {
			names := projects
			if !c.Has("projects") {
				continue // a host without projects has no project-level objects
			}
			for _, p := range names {
				if err := listKind(ki, p); err != nil {
					return nil, nil, err
				}
			}
		} else if err := listKind(ki, ""); err != nil {
			return nil, nil, err
		}
		listed[ki.Kind] = true
		if ki.Kind == api.KindProject {
			for k := range live {
				if k.Kind == api.KindProject {
					projects = append(projects, k.Name)
				}
			}
			sort.Strings(projects)
		}
	}

	var work, deletes []Item
	for _, ki := range model.Kinds {
		var want []*config.Object
		for _, o := range s.Fleet.ObjectsFor(host) {
			if o.Kind == ki.Kind {
				want = append(want, o)
			}
		}
		if !listed[ki.Kind] {
			for _, o := range want {
				items = append(items, Item{Host: host, Kind: ki.Kind, Project: o.Project, Name: o.Name, Action: ActionError,
					Details: []string{fmt.Sprintf("the server does not advertise %q", ki.Extension)}, Desired: o})
			}
			continue
		}
		for _, o := range want {
			it := Item{Host: host, Kind: ki.Kind, Project: o.Project, Name: o.Name, Desired: o}
			l, found := live[o.Key()]
			it = decide(s, c, it, o, l, found, me, live, desired)
			work = append(work, it)
		}
		// Live objects the repository does not declare.
		var keys []config.Key
		for k := range live {
			if k.Kind == ki.Kind {
				if _, declared := desired[k]; !declared {
					keys = append(keys, k)
				}
			}
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].Project != keys[j].Project {
				return keys[i].Project < keys[j].Project
			}
			return keys[i].Name < keys[j].Name
		})
		for _, k := range keys {
			l := live[k]
			if isBuiltin(k) && l.Meta.ManagedBy != me {
				// The daemon creates the storage named "default" at its
				// first start. They belong to the host: sync neither claims
				// nor reports them unless the repository declares them.
				continue
			}
			it := Item{Host: host, Kind: ki.Kind, Project: k.Project, Name: k.Name, Owner: l.Meta.ManagedBy}
			if l.Meta.ManagedBy == me {
				it.Action = ActionDelete
				it.Details = []string{"owned by this fleet, no longer declared"}
				it.Dangers = dangers(ki.Kind, l.Spec, nil)
			} else {
				it.Action = ActionUnmanaged
				it.Details = []string{ownerReason(l.Meta.ManagedBy, me)}
			}
			deletes = append(deletes, it)
		}
	}
	items = append(items, work...)
	protectProjects(deletes, live, me)
	for _, list := range [][]Item{work, deletes} {
		for i := range list {
			if l, ok := live[config.Key{Kind: list[i].Kind, Project: list[i].Project, Name: list[i].Name}]; ok {
				list[i].LiveUUID, list[i].LiveGeneration = l.Meta.UUID, l.Meta.Generation
			}
		}
	}
	mandatoryPolicies(deletes, work, live, desired)
	// Deletes run last and in reverse dependency order.
	sort.SliceStable(deletes, func(i, j int) bool {
		return model.Order(deletes[i].Kind) > model.Order(deletes[j].Kind)
	})
	items = append(items, deletes...)
	if opt.NoRecipes {
		return items, nil, nil
	}
	recipes, err := planRecipes(ctx, c, s, opt, host, items, live)
	return items, recipes, err
}

// isBuiltin reports the host-owned built-in storage (the dataset the host was set up with).
func isBuiltin(k config.Key) bool {
	return k.Name == "default" && k.Kind == api.KindStorage
}

// protectProjects turns the deletion of a project into a block when it
// still holds an object this plan does not
// delete (a project is deleted only when it is empty and owned).
func protectProjects(deletes []Item, live map[config.Key]Live, me string) {
	deleting := map[config.Key]bool{}
	for _, d := range deletes {
		if d.Action == ActionDelete {
			deleting[config.Key{Kind: d.Kind, Project: d.Project, Name: d.Name}] = true
		}
	}
	for i, d := range deletes {
		if d.Kind == api.KindStorage && d.Name == "default" && d.Action == ActionDelete {
			deletes[i].Action, deletes[i].Details, deletes[i].Dangers = ActionUnmanaged, []string{"the default storage is never deleted"}, nil
		}
		if d.Kind != api.KindProject || d.Action != ActionDelete {
			continue
		}
		var rest []string
		for k := range live {
			if k.Project == d.Name && k.Kind != api.KindProject && !deleting[k] {
				rest = append(rest, fmt.Sprintf("%s/%s", k.Kind, k.Name))
			}
		}
		if len(rest) > 0 {
			sort.Strings(rest)
			deletes[i].Action = ActionBlocked
			deletes[i].Details = []string{"project is not empty; sync deletes only empty projects. Remaining: " + strings.Join(rest, ", ")}
			deletes[i].Dangers = nil
		}
	}
}

// mandatoryPolicies keeps the mandatory firewall policies of a project as long as the project names them: the daemon
// deletes no policy its project mandates. A declared project lets one go when this plan updates it to a list without
// it (that update runs before every delete). An undeclared project lets one go only when this plan deletes the project
// too: apply then takes the policy out of the project's list just before it deletes the policy (Unmandate), checked
// against the project this plan saw, and expects the project's generation to rise by one for each such write.
// Otherwise the policy is blocked.
func mandatoryPolicies(deletes, work []Item, live map[config.Key]Live, desired map[config.Key]*config.Object) {
	projectAt := map[string]int{}
	for i, d := range deletes {
		if d.Kind == api.KindProject {
			projectAt[d.Name] = i
		}
	}
	dropped := map[string]func(string) bool{} // declared projects this plan updates: does the update drop the policy?
	for _, w := range work {
		if w.Kind != api.KindProject || w.Action != ActionUpdate {
			continue
		}
		first, _ := w.Spec.(api.ProjectSpec)
		post := w.Post
		dropped[w.Name] = func(n string) bool {
			return !slices.Contains(first.FirewallPolicies, n) && (post == nil || !slices.Contains(post.FirewallPolicies, n))
		}
	}
	for i, d := range deletes {
		pk := config.Key{Kind: api.KindProject, Name: d.Project}
		if d.Kind != api.KindFirewallPolicy || d.Action != ActionDelete {
			continue
		}
		if ps, _ := live[pk].Spec.(api.ProjectSpec); !slices.Contains(ps.FirewallPolicies, d.Name) {
			continue
		}
		block := func(why string) {
			deletes[i].Action, deletes[i].Dangers = ActionBlocked, nil
			deletes[i].Details = []string{"a mandatory policy of project " + d.Project + ", " + why}
		}
		if desired[pk] != nil {
			if drop := dropped[d.Project]; drop == nil || !drop(d.Name) {
				block("which this plan does not take out of the project's firewall_policies")
			}
			continue
		}
		if j, ok := projectAt[d.Project]; !ok || deletes[j].Action != ActionDelete {
			block("which stays")
			continue
		}
		deletes[i].Unmandate = true
		deletes[i].Details = append(deletes[i].Details, "taken out of the project's mandatory policies first")
	}
}

// decide compares one declared object with its live counterpart.
func decide(s *Session, c *sdk.Client, it Item, o *config.Object, l Live, found bool, me string, live map[config.Key]Live, desired map[config.Key]*config.Object) Item {
	fail := func(err error) Item {
		it.Action, it.Details = ActionError, []string{err.Error()}
		return it
	}
	spec, err := resolveSpec(s, c, o)
	if err != nil {
		return fail(err)
	}
	hash, labels, err := specHash(spec, o.Labels)
	if err != nil {
		return fail(err)
	}
	it.Spec = spec
	it.Build = o.Build && o.Kind == api.KindImage
	it.Meta = api.ObjectMeta{Name: o.Name, Labels: labels, ManagedBy: me}
	if ps, ok := spec.(api.ProjectSpec); ok {
		if msg := missingGrants(ps, it.Host, live, desired); msg != "" {
			return fail(errors.New(msg))
		}
		// The mandatory policies are a project-level object: a policy can be named only after it exists. Send the
		// project without the ones that do not exist yet first and set them in a second write.
		var present []string
		for _, pn := range ps.FirewallPolicies {
			if _, ok := live[config.Key{Kind: api.KindFirewallPolicy, Project: o.Name, Name: pn}]; ok {
				present = append(present, pn)
			}
		}
		if len(present) != len(ps.FirewallPolicies) {
			full := ps
			ps.FirewallPolicies = present
			it.Spec, it.Post = ps, &full
		}
		if !found {
			it.Meta.UUID = ProjectUUID(s.Fleet.Meta.ID, o.Name)
		}
	}
	if !found {
		it.Action = ActionCreate
		return it
	}
	it.Owner = l.Meta.ManagedBy
	if l.Meta.ManagedBy != me {
		it.Action = ActionRefuse
		it.Details = []string{ownerReason(l.Meta.ManagedBy, me)}
		return it
	}
	diffs, err := diffSpec(liveSecrets(spec, l.Spec), l.Spec)
	if err != nil {
		return fail(err)
	}
	if it.Post != nil {
		// Compare the full declaration, not the stripped first write.
		if diffs, err = diffSpec(*it.Post, l.Spec); err != nil {
			return fail(err)
		}
	}
	diffs = append(diffs, labelDiff(o.Labels, l.Meta.Labels)...)
	if len(diffs) == 0 && l.Meta.Labels[HashLabel] == hash {
		if it.Build && !l.Built {
			// Created earlier, but the build failed or never ran: a jail cannot start from it.
			it.Action = ActionUpdate
			it.Details = []string{"no generation built yet: build the first one"}
			return it
		}
		it.Action = ActionMatch
		it.Post = nil
		return it
	}
	it.Action = ActionUpdate
	it.Build = it.Build && !l.Built // an image that already has a generation is never rebuilt by sync
	if len(diffs) == 0 {
		diffs = []string{"the declaration changed since the last sync"}
	}
	it.Details = diffs
	full := spec
	if it.Post != nil {
		full = *it.Post
	}
	it.Dangers = dangers(o.Kind, l.Spec, full)
	if it.Post != nil {
		if lp, ok := l.Spec.(api.ProjectSpec); ok && len(lp.FirewallPolicies) > 0 {
			it.Dangers = append(it.Dangers, "the mandatory firewall policy is cleared until the new policy exists")
		}
	}
	return it
}

// missingGrants reports a network or storage grant the host cannot satisfy:
// it neither exists on the host nor is declared for it in the repository.
func missingGrants(ps api.ProjectSpec, host string, live map[config.Key]Live, desired map[config.Key]*config.Object) string {
	has := func(kind api.Kind, name string) bool {
		k := config.Key{Kind: kind, Name: name}
		_, l := live[k]
		_, d := desired[k]
		return l || d
	}
	var miss []string
	for _, g := range ps.Networks {
		if g.Network != "*" && !has(api.KindNetwork, g.Network) {
			miss = append(miss, fmt.Sprintf("network %q", g.Network))
		}
	}
	for _, g := range ps.Storage {
		if g.Storage != "*" && !has(api.KindStorage, g.Storage) {
			miss = append(miss, fmt.Sprintf("storage %q", g.Storage))
		}
	}
	if len(miss) == 0 {
		return ""
	}
	return fmt.Sprintf("host %s lacks %s that the project names; create or declare them before the project", host, strings.Join(miss, " and "))
}

// ProjectUUID is the identity every host's copy of a fleet project carries:
// derived from the fleet id and project name, so the same project has the
// same UUID on every host it spans.
func ProjectUUID(fleetID, project string) string {
	sum := sha1.Sum([]byte("jailops-sync/" + fleetID + "/project/" + project))
	b := sum[:16]
	b[6] = b[6]&0x0f | 0x50
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func ownerReason(owner, me string) string {
	switch owner {
	case "":
		return "not managed by jailops-sync"
	case me:
		return "owned by this fleet"
	}
	return fmt.Sprintf("managed_by %q, this fleet is %q", owner, me)
}

func sortedNames(m map[string]*config.Object) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// secretRefPrefix starts the stand-in of a secret in a resolved spec: it holds
// the reference and a digest of the stored ciphertext, and is replaced by a
// fresh sealed value only in the spec that is sent (see SealSecrets). A literal
// value that starts with it is refused when the repository is checked
// (config.SecretRefPrefix), so every such value is a stand-in.
const secretRefPrefix = config.SecretRefPrefix

// resolveSpec returns the spec used to hash and compare. For jails, env values
// "secret:<name>" (secrets/<name>.age) and "secret:<dotted.path>" (a value of
// the SOPS secrets file) become stable stand-ins, because sealing is randomised
// and could neither be hashed nor compared; only a server that advertises
// sealed_secrets_project takes them. Nothing is decrypted here.
func resolveSpec(s *Session, c *sdk.Client, o *config.Object) (any, error) {
	js, ok := o.Spec.(api.JailSpec)
	if !ok || len(o.SecretRefs) == 0 {
		return o.Spec, nil
	}
	if !c.Has(secrets.ExtSealedSecrets) {
		return nil, fmt.Errorf("jail %s uses secrets (%s) but the server does not advertise %q; sync never sends secrets in the clear",
			o.Name, strings.Join(o.SecretRefs, ", "), secrets.ExtSealedSecrets)
	}
	env := make(map[string]string, len(js.Env))
	for k, v := range js.Env {
		if name, ok := strings.CutPrefix(v, config.SecretPrefix); ok {
			d, err := StoreResolver{s.Store}.Stamp(name)
			if err != nil {
				return nil, err
			}
			v = secretRefPrefix + name + ":" + d
		}
		env[k] = v
	}
	js.Env = env
	return js, nil
}

// liveSecrets returns want with every secret stand-in replaced by the value the
// host holds for that variable. A stand-in says "the stored secret is
// unchanged", which the hash label decides; the sealed value on the host cannot
// be compared.
func liveSecrets(want, have any) any {
	w, ok := want.(api.JailSpec)
	if !ok {
		return want
	}
	h, _ := have.(api.JailSpec)
	env := make(map[string]string, len(w.Env))
	for k, v := range w.Env {
		if strings.HasPrefix(v, secretRefPrefix) {
			v = h.Env[k]
		}
		env[k] = v
	}
	w.Env = env
	return w
}

// SealSecrets replaces the secret stand-ins of a jail spec that is about to be
// sent to a host by values sealed to that host's key for the jail's project: the
// host opens them for the jails of that project only, and no other host can. The
// plaintext exists only in memory, and only a real apply gets here: planning
// never needs the key.
func SealSecrets(ctx context.Context, s *Session, c *sdk.Client, project string, spec any) (any, error) {
	js, ok := spec.(api.JailSpec)
	if !ok {
		return spec, nil
	}
	recipient := ""
	env := make(map[string]string, len(js.Env))
	for k, v := range js.Env {
		if rest, ok := strings.CutPrefix(v, secretRefPrefix); ok {
			i := strings.LastIndex(rest, ":")
			if i <= 0 {
				return nil, fmt.Errorf("env %s: %q is not a secret stand-in", k, v)
			}
			ref := rest[:i]
			if recipient == "" {
				info, err := c.Info(ctx)
				if err != nil {
					return nil, err
				}
				if recipient = info.SecretsRecipient; recipient == "" {
					return nil, fmt.Errorf("the host publishes no secrets key (secrets_recipient), so it cannot take sealed values")
				}
			}
			var plain []byte
			if config.IsSopsRef(ref) {
				val, err := s.Store.SopsValue(ref)
				if err != nil {
					return nil, err
				}
				plain = []byte(val)
			} else {
				b, err := s.Store.Decrypt(ref)
				if err != nil {
					return nil, err
				}
				plain = b
			}
			sealed, err := secrets.Seal(recipient, project, plain)
			if err != nil {
				return nil, err
			}
			v = sealed
		}
		env[k] = v
	}
	js.Env = env
	return js, nil
}

// specHash returns the hash label value and the full label set to write.
func specHash(spec any, user map[string]string) (string, map[string]string, error) {
	m, err := model.ToMap(spec)
	if err != nil {
		return "", nil, err
	}
	b, err := jsonCanon(map[string]any{"spec": m, "labels": user})
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(b)
	h := hex.EncodeToString(sum[:])[:16]
	labels := make(map[string]string, len(user)+1)
	for k, v := range user {
		labels[k] = v
	}
	labels[HashLabel] = h
	return h, labels, nil
}

// SpecHash returns the hash sync would record for a declaration.
func SpecHash(spec any, user map[string]string) (string, map[string]string, error) {
	return specHash(spec, user)
}

func diffSpec(want, have any) ([]string, error) {
	w, err := model.ToMap(want)
	if err != nil {
		return nil, err
	}
	h, err := model.ToMap(have)
	if err != nil {
		return nil, err
	}
	var out []string
	subsetDiff("spec", w, h, &out)
	return out, nil
}

// Counts returns the number of items per action.
func (p *Plan) Counts() map[Action]int {
	m := map[Action]int{}
	for _, i := range p.Items {
		m[i.Action]++
	}
	return m
}

// Summary is a one-line count.
func (p *Plan) Summary() string {
	c := p.Counts()
	s := fmt.Sprintf("%d create, %d update, %d delete, %d unchanged, %d unmanaged", c[ActionCreate], c[ActionUpdate], c[ActionDelete], c[ActionMatch], c[ActionUnmanaged])
	if c[ActionRefuse] > 0 {
		s += fmt.Sprintf(", %d refused", c[ActionRefuse])
	}
	if c[ActionBlocked] > 0 {
		s += fmt.Sprintf(", %d blocked", c[ActionBlocked])
	}
	if c[ActionError] > 0 {
		s += fmt.Sprintf(", %d error", c[ActionError])
	}
	if r := p.RecipeSummary(); r != "" {
		s += ", " + r
	}
	if len(p.Errors) > 0 {
		s += fmt.Sprintf(", %d host(s) unreachable", len(p.Errors))
	}
	return s
}

// Drifted reports whether the live fleet differs from the repository: any
// create, update, delete of an owned object, or a refusal. Unmanaged objects
// are not drift.
func (p *Plan) Drifted() bool {
	for _, i := range p.Items {
		switch i.Action {
		case ActionCreate, ActionUpdate, ActionDelete, ActionRefuse, ActionBlocked, ActionError:
			return true
		}
	}
	// A recipe that would be applied differs from the jail. A recipe that waits or is unknown is not drift: it is
	// printed, and it does not fail a drift check (a zero exit does not say those are converged).
	for _, r := range p.Recipes {
		if r.Action == RecipeApply || r.Action == RecipeError {
			return true
		}
	}
	return false
}

// Err joins host and item errors that make the plan unusable.
func (p *Plan) Err() error {
	var errs []error
	for _, e := range p.Errors {
		errs = append(errs, fmt.Errorf("host %s: %w", e.Host, e.Err))
	}
	for _, i := range p.Items {
		if i.Action == ActionError {
			errs = append(errs, fmt.Errorf("%s %s on %s: %s", i.Kind, i.Name, i.Host, strings.Join(i.Details, "; ")))
		}
	}
	for _, r := range p.Recipes {
		if r.Action == RecipeError {
			errs = append(errs, fmt.Errorf("recipe %s on %s: %s", r.Ref(), r.Host, r.Why))
		}
	}
	return errors.Join(errs...)
}

// Refusals returns the items refused for ownership.
func (p *Plan) Refusals() []Item {
	var out []Item
	for _, i := range p.Items {
		if i.Action == ActionRefuse {
			out = append(out, i)
		}
	}
	return out
}

// Dangerous returns the items that need --force. Deletes count only when
// prune is set, because otherwise they are not executed.
func (p *Plan) Dangerous(prune bool) []Item {
	var out []Item
	for _, i := range p.Items {
		if len(i.Dangers) == 0 || (i.Action == ActionDelete && !prune) {
			continue
		}
		out = append(out, i)
	}
	return out
}
