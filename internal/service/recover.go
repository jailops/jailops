package service

import (
	"context"
	"fmt"
	"jailops.net/jailops/internal/validate"
	"strconv"
	"strings"

	"jailops.net/jailops/internal/lifecycle"
	"jailops.net/jailops/internal/plan"
	"jailops.net/jailops/sdk/api"
)

// RecoveryOutcome says what startup recovery did with one interrupted run.
type RecoveryOutcome struct {
	Run    string
	Action string // one of api.RecoveryRolledBack, RecoveryCompleted, RecoveryDropped, RecoveryNeedsAttention
	Detail string
	// dropRecord: what needs attention is on the jail now (a condition, a record of its update history), so the
	// record leaves the journal and the run can be made again.
	dropRecord bool
	// earlier: a run of JailOps 0.9.2 (a kind this release does not have, or a jail of its old root layout), which
	// only 0.9.2 finishes or rolls back.
	earlier bool
}

// recoverInterrupted resolves what the previous process left behind: the
// operations that were running become failed ("interrupted"), and every
// journalled plan run is rolled back through the plan journal, so the pool is
// consistent and the jail startable on its old generation.
func (s *Service) recoverInterrupted(ctx context.Context) error {
	ops, err := s.d.DB.Operations.MarkInterrupted(ctx)
	if err != nil {
		return err
	}
	byID := map[string]*api.Operation{}
	for _, o := range ops {
		byID[o.ID] = o
	}
	recs, err := s.journal.List(ctx)
	if err != nil {
		return err
	}
	var outcomes []RecoveryOutcome
	for _, rec := range recs {
		out := s.recoverRun(ctx, rec)
		outcomes = append(outcomes, out)
		s.log.Warn("recovered an interrupted run", "run", out.Run, "action", out.Action, "detail", out.Detail)
		if req, ok := s.journal.getRequest(rec.ID); ok {
			op := byID[req.OpID]
			if op == nil {
				op, _ = s.d.DB.Operations.Get(ctx, req.OpID)
			}
			if op != nil && op.Error != nil {
				// the record is read through the API: the action only; what went wrong (out.Detail, paths and command text) is in the log line above
				op.Error = op.Error.WithDetail("recovery", out.Action)
				_ = s.d.DB.Operations.Put(ctx, *op)
			}
		}
		if out.Action != api.RecoveryNeedsAttention || out.dropRecord {
			_ = s.journal.Delete(ctx, rec.ID)
			s.journal.deleteRequest(rec.ID)
		}
	}
	for _, id := range s.journal.requestIDs() {
		if _, ok, _ := s.journal.Get(ctx, id); !ok {
			s.journal.deleteRequest(id) // the run finished; only its request was left
		}
	}
	if len(outcomes) > 0 {
		_ = s.RefreshJails(ctx)
		s.mu.Lock()
		s.recovered = outcomes
		s.mu.Unlock()
	}
	return nil
}

// Recovered returns what the last startup recovery did.
func (s *Service) Recovered() []RecoveryOutcome {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]RecoveryOutcome(nil), s.recovered...)
}

func (s *Service) recoverRun(ctx context.Context, rec plan.Record) RecoveryOutcome {
	out := RecoveryOutcome{Run: rec.ID}
	kind, rest, _ := strings.Cut(rec.ID, "/")
	req, haveReq := s.journal.getRequest(rec.ID)
	fail := func(err error) RecoveryOutcome {
		out.Action, out.Detail = api.RecoveryNeedsAttention, err.Error()
		out.earlier = api.IsCode(err, api.CodeUnsupported)
		// a run on a jail that is gone has nothing left to undo: its record would only refuse every later run of that
		// id, a jail made again with the name among them
		switch kind {
		case "start", "stop", "upgrade", "rollback":
			if s.life != nil {
				if ok, xerr := s.life.JailExists(ctx, rest); xerr == nil && !ok {
					out.Action, out.Detail, out.earlier = api.RecoveryDropped, "the jail is gone: nothing is left to undo", false
				}
			}
		}
		return out
	}
	recover := func(p *plan.Plan, err error) RecoveryOutcome {
		if err != nil {
			return fail(err)
		}
		found, err := s.life.RecoverRun(ctx, kind, rest, p)
		if err != nil {
			return fail(err)
		}
		out.Action = api.RecoveryRolledBack
		if !found {
			out.Action, out.Detail = api.RecoveryDropped, "the run had already ended"
		}
		return out
	}
	if s.life == nil {
		return fail(fmt.Errorf("no host role"))
	}
	switch kind {
	case "create":
		if !haveReq || req.Create == nil {
			return fail(fmt.Errorf("the create request was not recorded"))
		}
		if key, err := lifecycle.KeyOf(*req.Create); err == nil {
			s.place(key, req.Create.Spec.Storage)
			defer s.unplace(key)
		}
		p, _, err := s.life.PlanCreate(ctx, *req.Create, true)
		return recover(p, err)
	case "upgrade":
		if !haveReq || req.Upgrade == nil || req.State == nil {
			return fail(fmt.Errorf("the upgrade request was not recorded"))
		}
		ur := *req.Upgrade
		ur.Stamp, ur.Resume = req.Stamp, req.State
		p, _, err := s.life.PlanUpgrade(ctx, rest, ur)
		if p == nil && err == nil {
			return fail(fmt.Errorf("the upgrade plan cannot be rebuilt"))
		}
		o := recover(p, err)
		if o.Action == api.RecoveryDropped {
			return o
		}
		// nothing undoes pkg: a run that began changing packages is never "rolled back". The jail and its update history
		// say what is left (lifecycle.PropUpgradeInterrupted while the base part is not done), and the record goes so
		// that the upgrade can run again.
		detail := ""
		if to := s.life.UpgradeInterrupted(ctx, rest); to != "" {
			detail = "the upgrade to " + to + " was cut off while pkg changed the base packages: the root may hold packages of two releases; it is not started at boot until the upgrade is run again or rolled back"
		} else if beganChanging(rec) {
			detail = "the upgrade was cut off after it changed packages (the base, if it changed, is complete and its release recorded): the steps after it did not finish (the ports packages, the health check); run the upgrade again"
		}
		if detail != "" {
			o.Action, o.Detail, o.dropRecord = api.RecoveryNeedsAttention, detail, true
			project, name := validate.SplitQualified(rest)
			now := s.now().UTC()
			s.appendHistory(api.UpdateRecord{ID: "upd-" + s.stamp() + "-" + randHex(3), Jail: name, Project: project, Kind: api.UpdateKindOS, StartedAt: now, FinishedAt: now,
				Snapshot: lifecycle.UpgradeSnapshot(req.Stamp), To: s.life.UpgradeInterrupted(ctx, rest), Result: api.UpdateRecoveryNeeded, Error: "interrupted", Note: detail})
			return o
		}
		if o.Action == api.RecoveryRolledBack {
			// the replay finished the undo: the note of an earlier failed rollback no longer holds
			s.life.ClearUpgradeIncomplete(ctx, rest)
		}
		return o
	case "rollback":
		if !haveReq || req.Rollback == nil {
			return fail(fmt.Errorf("the rollback request was not recorded"))
		}
		if req.Rollback.Scope != api.RollbackRoot && req.Rollback.Scope != "" {
			out.Action, out.Detail = api.RecoveryDropped, "data rollbacks are forward-only; repeat the rollback if it did not finish"
			return out
		}
		if req.State == nil {
			return fail(fmt.Errorf("the rollback state was not recorded"))
		}
		ro := *req.Rollback
		ro.Stamp, ro.Resume = req.Stamp, req.State
		p, ur, err := s.life.PlanRollbackRoot(ctx, rest, ro)
		if p == nil && err == nil {
			return fail(fmt.Errorf("the rollback plan cannot be rebuilt"))
		}
		if err != nil {
			return fail(err)
		}
		if rec.Begun == 0 {
			out.Action, out.Detail = api.RecoveryDropped, "the rollback had not begun; repeat it"
			return out
		}
		// a root rollback only goes forward, and the root may be back already: it is finished, its release recorded
		found, err := s.life.FinishRun(ctx, kind, rest, p)
		if err != nil {
			return fail(err)
		}
		if !found {
			out.Action, out.Detail = api.RecoveryDropped, "the run had already ended"
			return out
		}
		s.life.FinishSwitch(ctx, rest, ur)
		out.Action, out.Detail = api.RecoveryCompleted, "the interrupted rollback of the root was finished"
		return out
	case "copy":
		if !haveReq || req.Copy == nil {
			return fail(fmt.Errorf("the copy request was not recorded"))
		}
		if si, ok := s.storageOfJail(req.Copy.Src); ok {
			s.place(req.Copy.Dst, si.Name)
			defer s.unplace(req.Copy.Dst)
		}
		p, _, err := s.life.PlanCopyFrom(ctx, req.Copy.Src, req.Copy.Dst, req.Copy.UUID, req.Stamp, req.Copy.Snapshot, true)
		return recover(p, err)
	case "import":
		if !haveReq || req.Import == nil {
			return fail(fmt.Errorf("the import request was not recorded"))
		}
		found, err := s.life.RecoverImport(ctx, rest, req.Import.UUID)
		if err != nil {
			return fail(err)
		}
		project, _ := validate.SplitQualified(rest)
		for _, v := range req.Import.Volumes {
			if err := s.dropVolume(ctx, project, v); err != nil {
				return fail(err)
			}
		}
		out.Action = api.RecoveryRolledBack
		if !found && len(req.Import.Volumes) == 0 {
			out.Action, out.Detail = api.RecoveryDropped, "the import had already ended"
		}
		return out
	case "start":
		p, err := s.life.PlanStart(ctx, rest)
		return recover(p, err)
	case "stop":
		if err := s.life.StopJail(ctx, rest); err != nil {
			return fail(err)
		}
		out.Action, out.Detail = api.RecoveryCompleted, "the jail was stopped"
		return out
	case "destroy":
		out.Action, out.Detail = api.RecoveryDropped, "the destroy was interrupted; delete the jail again to finish"
		return out
	case "image-build", "image-receive":
		// image-build/<image>/g<N>: remove the staging dataset of the run on
		// every pool (a receive stages on the pool that receives).
		img, g, _ := strings.Cut(rest, "/")
		n, _ := strconv.Atoi(strings.TrimPrefix(g, "g"))
		mgrs := s.imageManagers()
		if len(mgrs) == 0 || img == "" || n == 0 {
			return fail(fmt.Errorf("bad run id"))
		}
		for _, m := range mgrs {
			ds := m.Layout.StagingDS(img, n)
			if ok, _ := s.d.ImageZFS.Exists(ctx, ds); ok {
				if err := s.d.ImageZFS.DestroyRecursive(ctx, ds); err != nil {
					return fail(err)
				}
			}
		}
		out.Action, out.Detail = api.RecoveryRolledBack, "the staging dataset was removed"
		return out
	case "rename":
		// rename/<kind>/<project>/<name>: the steps were recorded before the first ran
		if !haveReq || req.Rename == nil {
			return fail(fmt.Errorf("the rename request was not recorded"))
		}
		found, err := s.planExec.Recover(ctx, rec.ID, s.renameExecPlan(req.Rename.Steps))
		if err != nil {
			return fail(err)
		}
		out.Action, out.Detail = api.RecoveryRolledBack, "the interrupted rename was undone; the old name is in force"
		if !found {
			out.Action, out.Detail = api.RecoveryDropped, "the run had already ended"
		}
		return out
	case "image-delete":
		out.Action, out.Detail = api.RecoveryDropped, "the generation delete was interrupted; delete it again to finish"
		return out
	case "fill-volume":
		// fill-volume/<project>_<name>: the copy of a host directory into a new volume was cut off; the volume is half
		// filled, so it goes, as after a failed copy
		if !haveReq || req.Volume == nil {
			return fail(fmt.Errorf("the volume request was not recorded"))
		}
		if err := s.dropVolume(ctx, req.Volume.Project, req.Volume.Name); err != nil {
			return fail(err)
		}
		out.Action, out.Detail = api.RecoveryRolledBack, "the volume whose copy was cut off was removed; create it again"
		return out
	case "create-volume":
		// create-volume/<project>_<name>: the dataset the run made is taken away again (the volume has no object yet:
		// the object is stored after the dataset is complete), so the name can be used again
		if !haveReq || req.Volume == nil {
			return fail(fmt.Errorf("the volume request was not recorded"))
		}
		found, err := s.life.RecoverCreateVolume(ctx, *req.Volume)
		if err != nil {
			return fail(err)
		}
		out.Action, out.Detail = api.RecoveryRolledBack, "the interrupted creation of the volume was undone; create it again"
		if !found {
			out.Action, out.Detail = api.RecoveryDropped, "the run had already ended"
		}
		return out
	}
	o := fail(fmt.Errorf("unknown run kind %q", kind))
	o.earlier = true
	return o
}

// beganChanging says whether an upgrade run had begun a step that changes packages: the note before pkg's base step,
// or the ports packages.
func beganChanging(rec plan.Record) bool {
	for i, n := range rec.Steps {
		if n == "note-upgrading" || n == "ports" {
			return rec.Begun > i
		}
	}
	return false
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

var _ = lifecycle.PropGen
