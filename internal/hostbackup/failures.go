package hostbackup

import (
	"context"
	"sort"

	"jailops.net/jailops/sdk/api"
)

// ScheduledFailures returns the scheduled runs whose result still stands as a failure: for each policy, jail, kind
// (backup or restore test) and target, the newest scheduled run, when it did not work. Config.Notify is told these
// results as they happen; the catalog keeps them across a restart of the daemon, so that a backup that failed at 03:00
// is still reported after a package upgrade restarted the daemon at 04:00. A run that found the jail busy or the node
// in maintenance was deferred, not failed, and is left out as Notify leaves it out.
func (s *Service) ScheduledFailures(ctx context.Context) ([]Run, error) {
	runs, err := s.deps.Catalog.Runs(ctx)
	if err != nil {
		return nil, err
	}
	type key struct{ project, policy, jail, kind, target string }
	newest := map[key]Run{}
	for _, r := range runs {
		if !r.Scheduled || (r.Kind != RunBackup && r.Kind != RunDrill) || r.Code == api.CodeBusy || r.Code == api.CodeMaintenance {
			continue
		}
		k := key{r.Project, r.Policy, r.Jail, r.Kind, r.Target}
		if cur, ok := newest[k]; !ok || !r.Finished.Before(cur.Finished) {
			newest[k] = r
		}
	}
	var out []Run
	for _, r := range newest {
		if !r.OK {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Finished.Before(out[j].Finished) })
	return out, nil
}
