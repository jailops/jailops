package node

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"jailops.net/jailops/internal/node/ctl"
	"jailops.net/jailops/internal/retention"
	"jailops.net/jailops/sdk/api"
)

// RetentionOptions tune a retention run.
type RetentionOptions struct {
	// DryRun returns the exact plan and removes nothing.
	DryRun bool `json:"dry_run,omitempty"`
	// Group limits the run to one group.
	Group string `json:"group,omitempty"`
}

// RetentionDecision is the verdict on one snapshot.
type RetentionDecision struct {
	Snapshot string    `json:"snapshot"`
	Time     time.Time `json:"time"`
	Reasons  []string  `json:"reasons"`
}

// RetentionGroup is the plan for one group.
type RetentionGroup struct {
	Group string `json:"group"`
	// Policy is the node's own retention for the group, from Source.
	Policy api.RetentionPolicy `json:"policy"`
	Source string              `json:"policy_source"` // group, default, config or none
	// Policies are the retentions the backup policies that made the group's snapshots asked for, each applied to the
	// snapshots of its policy (the newest one a policy sent wins).
	Policies []PolicyRetention   `json:"policies,omitempty"`
	Keep     []RetentionDecision `json:"keep"`
	Delete   []RetentionDecision `json:"delete"`
	Deleted  []string            `json:"deleted,omitempty"`
	Skipped  []string            `json:"skipped,omitempty"`
	Error    string              `json:"error,omitempty"`
}

// PolicyRetention is the retention a backup policy asked for.
type PolicyRetention struct {
	Policy    string              `json:"policy"`
	Retention api.RetentionPolicy `json:"retention"`
}

// RetentionResult is the outcome of a retention run.
type RetentionResult struct {
	DryRun  bool             `json:"dry_run"`
	Groups  []RetentionGroup `json:"groups"`
	Deleted int              `json:"deleted"`
}

// policyFor resolves the policy of a group: its own row, the default row, the
// configured default. Anything unknown or unparseable keeps everything.
func (n *Node) policyFor(rows map[string]ctl.RetentionPolicyRow, group string) (api.RetentionPolicy, *time.Location, string, error) {
	row, ok := rows[group]
	src := "group"
	if !ok {
		row, ok = rows["default"]
		src = "default"
	}
	if !ok {
		loc := time.UTC
		if n.cfg.RetentionTimezone != "" {
			if l, err := time.LoadLocation(n.cfg.RetentionTimezone); err == nil {
				loc = l
			}
		}
		return n.cfg.RetentionDefault, loc, "config", nil
	}
	var p api.RetentionPolicy
	if err := json.Unmarshal(row.Policy, &p); err != nil {
		return api.RetentionPolicy{}, time.UTC, src, errors.New("the stored policy is unreadable; keeping everything")
	}
	loc, err := time.LoadLocation(row.Timezone)
	if err != nil {
		return api.RetentionPolicy{}, time.UTC, src, errors.New("unknown time zone " + row.Timezone + "; keeping everything")
	}
	return p, loc, src, nil
}

// Retention evaluates the policies and, unless DryRun, deletes what they expire.
// Retention is a pure function over snapshot times (the node's own commit
// time, which a host cannot forge) and the policies; the newest snapshot is never
// removed, protected snapshots are kept, and a snapshot an open session uses as
// its previous snapshot is kept. Chunks are left for GC.
//
// A snapshot is kept when the node's own retention keeps it or the backup policy that made it does (see planGroup):
// the node's retention is a floor that a host, which sends its policy's retention with each commit, cannot lower, so a
// host that is taken over cannot have its older backups deleted by asking for less.
func (n *Node) Retention(ctx context.Context, opts RetentionOptions, actor string) (*RetentionResult, ctl.Job, error) {
	if !opts.DryRun {
		if err := n.requireOnline(); err != nil {
			return nil, ctl.Job{}, err
		}
	}
	var res *RetentionResult
	job, err := n.runJob(ctx, ctl.JobRetention, actor, opts, func(ctx context.Context) (any, error) {
		var e error
		res, e = n.retention(ctx, opts, actor)
		return res, e
	})
	return res, job, err
}

// StartRetention runs retention in the background.
func (n *Node) StartRetention(opts RetentionOptions, actor string) (ctl.Job, error) {
	if !opts.DryRun {
		if err := n.requireOnline(); err != nil {
			return ctl.Job{}, err
		}
	}
	return n.startAsync(ctl.JobRetention, actor, opts, func(ctx context.Context) (any, error) { return n.retention(ctx, opts, actor) })
}

func (n *Node) retention(ctx context.Context, opts RetentionOptions, actor string) (*RetentionResult, error) {
	rows, err := n.db.RetentionPolicies(ctx)
	if err != nil {
		return nil, err
	}
	byScope := map[string]ctl.RetentionPolicyRow{}
	for _, r := range rows {
		byScope[r.Scope] = r
	}
	pinned, err := n.db.PinnedSnapshots(ctx)
	if err != nil {
		return nil, err
	}
	snaps, err := n.db.Snapshots(ctx, opts.Group)
	if err != nil {
		return nil, err
	}
	groups := map[string][]ctl.Snapshot{}
	var order []string
	for _, s := range snaps {
		if _, ok := groups[s.GroupID]; !ok {
			order = append(order, s.GroupID)
		}
		groups[s.GroupID] = append(groups[s.GroupID], s)
	}
	out := &RetentionResult{DryRun: opts.DryRun}
	now := n.now()
	for _, g := range order {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		pol, loc, src, perr := n.policyFor(byScope, g)
		rg := RetentionGroup{Group: g, Policy: pol, Source: src}
		if perr != nil {
			rg.Error = perr.Error()
			out.Groups = append(out.Groups, rg)
			continue
		}
		rg.Keep, rg.Delete, rg.Policies = planGroup(groups[g], func(s ctl.Snapshot) bool { return s.Protected || pinned[[2]string{g, s.SnapshotID}] },
			pol, now, n.retentionOptions(loc))
		if !opts.DryRun {
			for _, d := range rg.Delete {
				err := n.deleteNow(ctx, g, d.Snapshot, actor)
				switch {
				case err == nil:
					rg.Deleted = append(rg.Deleted, d.Snapshot)
					out.Deleted++
				case errors.Is(err, ErrProtected) || api.IsCode(err, api.CodeNotFound):
					rg.Skipped = append(rg.Skipped, d.Snapshot)
				default:
					rg.Error = err.Error()
					out.Groups = append(out.Groups, rg)
					return out, err
				}
			}
		}
		out.Groups = append(out.Groups, rg)
	}
	return out, nil
}

// planGroup decides which snapshots of one group to keep. Each backup policy's retention (the newest one its snapshots
// carry) is evaluated over the snapshots that policy made; the node's own retention over all of them when it says
// something, and otherwise over the snapshots no policy set a retention for, which it then keeps. A snapshot is kept
// when any of these keeps it: the node's retention is a floor a policy cannot lower, and a policy keeps its snapshots
// longer than the node would. Several policies of one group each keep their own.
func planGroup(snaps []ctl.Snapshot, held func(ctl.Snapshot) bool, node api.RetentionPolicy, now time.Time, opt retention.Options) (keep, del []RetentionDecision, used []PolicyRetention) {
	all := make([]retention.Snapshot, 0, len(snaps))
	var own []retention.Snapshot
	byPolicy := map[string][]retention.Snapshot{}
	rules := map[string]api.RetentionPolicy{}
	for _, s := range snaps { // oldest first: the newest retention of a policy wins
		rs := retention.Snapshot{Name: s.SnapshotID, Time: s.CommittedAt, Held: held(s)}
		all = append(all, rs)
		if r := s.Retention; r != nil && r.Last+r.Hourly+r.Daily+r.Weekly+r.Monthly+r.Yearly > 0 {
			byPolicy[r.Policy] = append(byPolicy[r.Policy], rs)
			rules[r.Policy] = api.RetentionPolicy{Last: r.Last, Hourly: r.Hourly, Daily: r.Daily, Weekly: r.Weekly, Monthly: r.Monthly, Yearly: r.Yearly}
		} else {
			own = append(own, rs)
		}
	}
	reasons := map[string][]string{}
	kept := func(res retention.Result, prefix string) {
		for _, d := range res.Keep {
			for _, r := range d.Reasons {
				reasons[d.Snapshot.Name] = append(reasons[d.Snapshot.Name], prefix+r)
			}
		}
	}
	if node != (api.RetentionPolicy{}) {
		kept(retention.Evaluate(all, node, now, opt), "")
	} else {
		kept(retention.Evaluate(own, node, now, opt), "")
	}
	names := make([]string, 0, len(rules))
	for p := range rules {
		names = append(names, p)
	}
	sort.Strings(names)
	for _, p := range names {
		used = append(used, PolicyRetention{Policy: p, Retention: rules[p]})
		kept(retention.Evaluate(byPolicy[p], rules[p], now, opt), "policy "+p+": ")
	}
	sort.SliceStable(all, func(i, j int) bool {
		if !all[i].Time.Equal(all[j].Time) {
			return all[i].Time.After(all[j].Time)
		}
		return all[i].Name > all[j].Name
	})
	for _, s := range all {
		if r, ok := reasons[s.Name]; ok {
			keep = append(keep, RetentionDecision{Snapshot: s.Name, Time: s.Time, Reasons: r})
		} else {
			del = append(del, RetentionDecision{Snapshot: s.Name, Time: s.Time, Reasons: []string{retention.ReasonExpired}})
		}
	}
	return keep, del, used
}
