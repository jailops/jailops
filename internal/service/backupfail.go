package service

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"jailops.net/jailops/sdk/api"
)

// backupFailure is a scheduled backup that did not work.
type backupFailure struct {
	Project, Policy, Jail, Err string
	At                         time.Time
}

// BackupResult is told by the scheduler how a scheduled backup ended. A failure is kept for jailops doctor and sent as
// an event (backup-failed); the next backup of that policy and jail that works clears it.
func (s *Service) BackupResult(project, policy, jail string, err error) {
	key := project + "/" + policy + "/" + jail
	s.backupMu.Lock()
	if s.backupFails == nil {
		s.backupFails = map[string]backupFailure{}
	}
	if err == nil {
		delete(s.backupFails, key)
		s.backupMu.Unlock()
		return
	}
	msg := firstLine(err.Error())
	s.backupFails[key] = backupFailure{Project: project, Policy: policy, Jail: jail, Err: msg, At: s.now()}
	s.backupMu.Unlock()
	s.emitIn(context.Background(), project, "backup-failed", "/api/v1/backup/policies/"+policy)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}

// doctorBackups warns once when the host has a backup section and no key (the scheduled state backup and every
// policy need it; the scheduler leaves the state backup out meanwhile), and for each policy whose last scheduled
// backup failed. The key check reads only whether the host holds one and never waits on the backup node.
func (s *Service) doctorBackups(c *checkSet) {
	if a := s.d.BackupAdmin; a != nil && !a.HasKey() {
		what := "a backup policy cannot be created"
		if sched := a.StateSchedule(); sched != "" {
			what = fmt.Sprintf("the state backup (state_schedule %q) does not run and %s", sched, what)
		}
		c.add("backup.key", api.DoctorWarn, "this host has a backup section and no backup key: "+what,
			"run 'jailops backup key create' (it prints the recovery key once), or 'jailops backup key import' on a host that lost its key")
	}
	s.backupMu.Lock()
	var fails []backupFailure
	for _, f := range s.backupFails {
		fails = append(fails, f)
	}
	s.backupMu.Unlock()
	if len(fails) == 0 {
		return
	}
	sort.Slice(fails, func(i, j int) bool { return fails[i].Policy+fails[i].Jail < fails[j].Policy+fails[j].Jail })
	var l []string
	for _, f := range fails {
		l = append(l, fmt.Sprintf("policy %s, jail %s (%s ago): %s", f.Policy, f.Jail, s.now().Sub(f.At).Round(time.Minute), f.Err))
	}
	c.add("backup.recent", api.DoctorWarn, "the last scheduled backup failed: "+strings.Join(l, "; "),
		"jailops backup run POLICY tries again; jailops backup list shows what exists; the daemon's log has the whole error")
}
