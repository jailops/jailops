// Package apply executes a plan through the SDK.
//
// Safety rules:
//
//   - Nothing runs if the plan has an error, an ownership refusal, or a
//     refuse-worthy change without Force.
//   - Update and delete re-read the live object and re-check that this
//     fleet owns it immediately before writing, and write with its ETag, so a
//     concurrent change is a conflict, never an overwrite.
//   - Deletes run only with Prune, and only for owned objects.
//   - On a host, the first failure stops that host (later objects may depend
//     on it); other hosts continue. A failed create or update of a kind no
//     object depends on (model.KindInfo.NoDependents) is reported and the
//     host goes on.
package apply

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"jailops.net/jailops/internal/fleet/applylog"
	"jailops.net/jailops/internal/fleet/model"
	"jailops.net/jailops/internal/fleet/plan"
	"jailops.net/jailops/sdk"
	"jailops.net/jailops/sdk/api"
)

// Options tune an apply.
type Options struct {
	// Prune also deletes owned objects the repository no longer declares.
	Prune bool
	// Force allows refuse-worthy changes.
	Force bool
	Log   *applylog.Log
	Out   io.Writer
}

// Outcome of one item.
type Outcome struct {
	Item   plan.Item
	Status string // ok, failed, skipped
	Err    error
	// Contained is a failure that did not stop its host: the object is one nothing depends on.
	Contained bool
}

// Result of an apply.
type Result struct {
	Outcomes []Outcome
	// Recipes are the outcomes of the recipes, in the order they ran.
	Recipes []RecipeOutcome
}

// Failed returns the failed outcomes.
func (r Result) Failed() []Outcome {
	var out []Outcome
	for _, o := range r.Outcomes {
		if o.Status == "failed" {
			out = append(out, o)
		}
	}
	return out
}

// Check returns why the plan must not be applied, or nil.
func Check(p *plan.Plan, opt Options) error {
	if err := p.Err(); err != nil {
		return fmt.Errorf("the plan has errors, nothing applied:\n%w", err)
	}
	if refs := p.Refusals(); len(refs) > 0 {
		var b strings.Builder
		for _, i := range refs {
			fmt.Fprintf(&b, "\n  %s %s on %s: %s", i.Kind, i.Name, i.Host, strings.Join(i.Details, "; "))
		}
		return fmt.Errorf("refusing to touch objects this fleet does not own (use `adopt --claim` to take one over deliberately):%s", b.String())
	}
	if d := p.Dangerous(opt.Prune); len(d) > 0 && !opt.Force {
		var b strings.Builder
		for _, i := range d {
			for _, g := range i.Dangers {
				fmt.Fprintf(&b, "\n  %s %s on %s: %s", i.Kind, i.Name, i.Host, g)
			}
		}
		return fmt.Errorf("refusing: dangerous changes need --force:%s", b.String())
	}
	return nil
}

// Run applies the plan. It returns an error when Check fails or any item failed.
func Run(ctx context.Context, s *plan.Session, p *plan.Plan, opt Options) (Result, error) {
	if opt.Out == nil {
		opt.Out = io.Discard
	}
	var res Result
	if err := Check(p, opt); err != nil {
		opt.Log.Write(applylog.KindApplyError, map[string]any{"error": err.Error(), "phase": "check"})
		return res, err
	}
	opt.Log.Write(applylog.KindApplyStart, map[string]any{
		"fleet": p.FleetID, "hosts": p.Hosts, "summary": p.Summary(), "prune": opt.Prune, "force": opt.Force,
	})
	// The plan names the machines it was made for: a host that answers with another identity now (an alias or a
	// hub entry that points elsewhere) is not touched.
	badHost := map[string]error{}
	for _, host := range p.Hosts {
		want := p.HostUUIDs[host]
		if want == "" {
			continue
		}
		got, err := s.HostUUID(ctx, host)
		switch {
		case err != nil:
			badHost[host] = err
		case got != want:
			badHost[host] = fmt.Errorf("host %s answers with identity %s, the plan was made for %s: plan again", host, got, want)
		}
	}
	me := s.Fleet.ManagedBy()
	byHost := map[string][]plan.Item{}
	for _, it := range p.Items {
		byHost[it.Host] = append(byHost[it.Host], it)
	}
	for _, host := range p.Hosts {
		stopped := false
		for _, it := range byHost[host] {
			switch it.Action {
			case plan.ActionMatch, plan.ActionUnmanaged:
				continue
			case plan.ActionBlocked:
				res.add(opt, it, "skipped", errors.New(strings.Join(it.Details, "; ")))
				continue
			case plan.ActionDelete:
				if !opt.Prune {
					res.add(opt, it, "skipped", errors.New("owned but undeclared; pass --prune to delete"))
					continue
				}
			}
			if err := badHost[host]; err != nil {
				res.add(opt, it, "failed", err)
				continue
			}
			if stopped {
				res.add(opt, it, "skipped", errors.New("an earlier change on this host failed"))
				continue
			}
			if err := ctx.Err(); err != nil {
				return res, err
			}
			if it.Unmandate {
				// its own outcome: a policy delete that fails after this write leaves the project changed
				j := projectDelete(byHost[host], it.Project)
				step, err := unmandate(ctx, s, it, byHost[host], j, me)
				if err != nil {
					res.add(opt, step, "failed", err)
					res.add(opt, it, "skipped", errors.New("its project still names it as a mandatory policy"))
					stopped = true
					continue
				}
				res.add(opt, step, "ok", nil)
				// the project's own delete expects the generation this write made
				if byHost[host][j].LiveGeneration > 0 {
					byHost[host][j].LiveGeneration++
				}
			}
			if err := applyItem(ctx, s, it, me); err != nil {
				c := contained(it, err)
				res.addOutcome(opt, Outcome{Item: it, Status: "failed", Err: err, Contained: c})
				stopped = !c
				continue
			}
			res.add(opt, it, "ok", nil)
		}
	}
	// Second writes (a project's mandatory firewall policy, which exists
	// only once the project's policies have been created).
	for _, host := range p.Hosts {
		for _, it := range byHost[host] {
			if it.Post == nil || (it.Action != plan.ActionCreate && it.Action != plan.ActionUpdate) {
				continue
			}
			if failedOn(res, host) {
				break
			}
			post := it
			post.Action, post.Spec = plan.ActionUpdate, *it.Post
			post.Details = []string{"set the mandatory firewall policy"}
			if err := applyItem(ctx, s, post, me); err != nil {
				res.add(opt, post, "failed", err)
				break
			}
			res.add(opt, post, "ok", nil)
		}
	}
	applyRecipes(ctx, s, p, opt, &res)
	failed := res.Failed()
	failedRecipes := res.FailedRecipes()
	opt.Log.Write(applylog.KindApplyEnd, map[string]any{"fleet": p.FleetID, "summary": p.Summary(), "failed": len(failed) + len(failedRecipes)})
	if len(failed)+len(failedRecipes) > 0 {
		var errs []error
		for _, f := range failed {
			errs = append(errs, fmt.Errorf("%s %s on %s (%s): %w", f.Item.Kind, f.Item.Name, f.Item.Host, f.Item.Action, f.Err))
		}
		for _, f := range failedRecipes {
			errs = append(errs, fmt.Errorf("recipe %s on %s: %w", f.Item.Ref(), f.Item.Host, f.Err))
		}
		return res, errors.Join(errs...)
	}
	return res, nil
}

// contained reports whether a failure of the item leaves the later objects of its host alone: the item is one nothing
// depends on, and the host refused this object (invalid, unsupported), as a host without a backup key refuses a backup
// policy. A host that cannot be reached, refuses the credential or fails inside (transport, unauthorized, forbidden,
// internal, rate_limited, busy) is not refusing one object: the host stops at once, and the next objects are not tried
// against it.
func contained(it plan.Item, err error) bool {
	ki, ok := model.KindOf(it.Kind)
	if !ok || !ki.NoDependents || (it.Action != plan.ActionCreate && it.Action != plan.ActionUpdate) {
		return false
	}
	return api.IsCode(err, api.CodeInvalid) || api.IsCode(err, api.CodeUnsupported)
}

// failedOn reports whether a failure stopped the host.
func failedOn(r Result, host string) bool {
	for _, o := range r.Outcomes {
		if o.Status == "failed" && !o.Contained && o.Item.Host == host {
			return true
		}
	}
	return false
}

func (r *Result) add(opt Options, it plan.Item, status string, err error) {
	r.addOutcome(opt, Outcome{Item: it, Status: status, Err: err})
}

func (r *Result) addOutcome(opt Options, o Outcome) {
	r.Outcomes = append(r.Outcomes, o)
	it, status := o.Item, o.Status
	data := map[string]any{"host": it.Host, "kind": string(it.Kind), "project": it.Project, "name": it.Name, "action": string(it.Action), "status": status}
	line := fmt.Sprintf("  %-8s %s %s", status, it.Host, it.Ref())
	if o.Err != nil {
		data["error"] = o.Err.Error()
		line += ": " + o.Err.Error()
	}
	if o.Contained {
		data["contained"] = true
		line += "; nothing depends on it, the host goes on"
	}
	opt.Log.Write(applylog.KindChange, data)
	fmt.Fprintf(opt.Out, "%s (%s)\n", line, it.Action)
}

func applyItem(ctx context.Context, s *plan.Session, it plan.Item, me string) error {
	c, err := s.Client(ctx, it.Host)
	if err != nil {
		return err
	}
	c = plan.ScopeClient(c, it.Kind, it.Project)
	ad, err := plan.AdapterFor(it.Kind)
	if err != nil {
		return err
	}
	if it.Action == plan.ActionCreate || it.Action == plan.ActionUpdate {
		if it.Spec, err = plan.SealSecrets(ctx, s, c, it.Project, it.Spec); err != nil {
			return err
		}
	}
	switch it.Action {
	case plan.ActionCreate:
		if err := ad.Create(ctx, c, it.Meta, it.Spec); err != nil {
			return err
		}
		if it.Kind == api.KindJail {
			return afterCreate(ctx, c, it)
		}
		if it.Build {
			return buildImage(ctx, c, it.Name)
		}
		return nil
	case plan.ActionUpdate:
		live, etag, err := ad.Get(ctx, c, it.Name)
		if err != nil {
			return err
		}
		if live.Meta.ManagedBy != me {
			return fmt.Errorf("ownership changed since planning: managed_by is now %q", live.Meta.ManagedBy)
		}
		if err := sameAsPlanned(it, live); err != nil {
			return err
		}
		meta := it.Meta
		meta.UUID = "" // the server keeps the identity it assigned
		meta.Labels = keepRecipeLabels(meta.Labels, live.Meta.Labels)
		if err := ad.Update(ctx, c, meta, it.Spec, etag); err != nil {
			return err
		}
		if it.Build {
			return buildImage(ctx, c, it.Name)
		}
		return nil
	case plan.ActionDelete:
		live, etag, err := ad.Get(ctx, c, it.Name)
		if err != nil {
			return err
		}
		if live.Meta.ManagedBy != me {
			return fmt.Errorf("ownership changed since planning: managed_by is now %q", live.Meta.ManagedBy)
		}
		if err := sameAsPlanned(it, live); err != nil {
			return err
		}
		return ad.Delete(ctx, c, it.Name, etag)
	}
	return fmt.Errorf("action %q is not executable", it.Action)
}

// projectDelete is the index of the plan's delete of a project among the items of its host, or -1.
func projectDelete(items []plan.Item, project string) int {
	for i, it := range items {
		if it.Kind == api.KindProject && it.Name == project && it.Action == plan.ActionDelete {
			return i
		}
	}
	return -1
}

// unmandate takes the firewall policy of a delete item out of the mandatory policies of its project, which the plan
// deletes too (items[j]). The policy and the project must still be the ones the plan saw: owned, same UUID, same
// generation (the project's as items[j] expects it, raised by the earlier writes of this kind). It returns the step
// as an item of its own, for the outcome.
func unmandate(ctx context.Context, s *plan.Session, it plan.Item, items []plan.Item, j int, me string) (plan.Item, error) {
	step := plan.Item{Host: it.Host, Kind: api.KindProject, Name: it.Project, Action: plan.ActionUpdate,
		Details: []string{"take firewall policy " + it.Name + " out of the mandatory policies"}}
	if j < 0 {
		return step, fmt.Errorf("the plan does not delete project %s, which names %s as mandatory", it.Project, it.Name)
	}
	step.LiveUUID, step.LiveGeneration = items[j].LiveUUID, items[j].LiveGeneration
	c, err := s.Client(ctx, it.Host)
	if err != nil {
		return step, err
	}
	pad, err := plan.AdapterFor(it.Kind)
	if err != nil {
		return step, err
	}
	pol, _, err := pad.Get(ctx, plan.ScopeClient(c, it.Kind, it.Project), it.Name)
	if err != nil {
		return step, err
	}
	if pol.Meta.ManagedBy != me {
		return step, fmt.Errorf("ownership of %s changed since planning: managed_by is now %q", it.Ref(), pol.Meta.ManagedBy)
	}
	if err := sameAsPlanned(it, pol); err != nil {
		return step, err
	}
	ad, err := plan.AdapterFor(api.KindProject)
	if err != nil {
		return step, err
	}
	p, etag, err := ad.Get(ctx, c, it.Project)
	if err != nil {
		return step, err
	}
	if p.Meta.ManagedBy != me {
		return step, fmt.Errorf("ownership changed since planning: managed_by is now %q", p.Meta.ManagedBy)
	}
	if err := sameAsPlanned(step, p); err != nil {
		return step, err
	}
	spec := p.Spec.(api.ProjectSpec)
	spec.FirewallPolicies = slices.DeleteFunc(slices.Clone(spec.FirewallPolicies), func(n string) bool { return n == it.Name })
	meta := p.Meta
	meta.UUID = ""
	return step, ad.Update(ctx, c, meta, spec, etag)
}

// sameAsPlanned refuses to change or delete an object other than the one the plan was made for: the generation of an
// object counts from 1 again when one of the same name is created anew, so the plan keeps the UUID (incarnation) and
// the generation (revision) it saw. A plan older than the object is a plan to make again, not one to apply.
func sameAsPlanned(it plan.Item, live plan.Live) error {
	if it.LiveUUID != "" && live.Meta.UUID != it.LiveUUID {
		return fmt.Errorf("%s was created again since the plan was made (uuid %s, planned %s): plan again", it.Ref(), live.Meta.UUID, it.LiveUUID)
	}
	if it.LiveGeneration > 0 && live.Meta.Generation != it.LiveGeneration {
		return fmt.Errorf("%s changed since the plan was made (generation %d, planned %d): plan again", it.Ref(), live.Meta.Generation, it.LiveGeneration)
	}
	return nil
}

// buildImage builds the next generation of an image and waits for it. Only a declared `build: true` image on a host
// that holds no generation gets here.
func buildImage(ctx context.Context, c *sdk.Client, name string) error {
	op, err := c.Images().Build(ctx, name, api.ImageBuild{})
	if err == nil {
		_, err = op.Wait(ctx)
	}
	if err != nil {
		return fmt.Errorf("image %s: building the first generation failed: %w", name, err)
	}
	return nil
}

// afterCreate starts a new jail that is declared with start: true. It is the only start sync ever does: a jail that exists
// and was stopped is never started again.
func afterCreate(ctx context.Context, c *sdk.Client, it plan.Item) error {
	if !it.Desired.Start {
		return nil
	}
	op, err := c.Jails().Start(ctx, it.Name)
	if err == nil {
		_, err = op.Wait(ctx)
	}
	if err != nil {
		return fmt.Errorf("jail created, but start failed: %w", err)
	}
	return nil
}
