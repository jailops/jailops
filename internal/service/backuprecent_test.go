package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"jailops.net/jailops/internal/service"
	"jailops.net/jailops/sdk/api"
)

// failAdmin is a host whose backup catalog recorded a failed scheduled backup before the daemon started.
type failAdmin struct {
	keyAdmin
	fails []service.FailedRun
}

func (f *failAdmin) ScheduledFailures(context.Context) ([]service.FailedRun, error) {
	return f.fails, nil
}

func recentChecks(s *service.Service, ctx context.Context) []api.DoctorCheck {
	var out []api.DoctorCheck
	for _, c := range s.Doctor(ctx).Checks {
		if c.Name == "backup.recent" {
			out = append(out, c)
		}
	}
	return out
}

// A restart (a package upgrade at 04:00) does not clear the warning of a backup that failed at 03:00: doctor reads what
// the backup catalog kept, until a backup of that policy and jail works.
func TestBackupRecentSurvivesARestart(t *testing.T) {
	_, s := newEnv(t)
	g := as(globalAdmin, "")
	admin := &failAdmin{fails: []service.FailedRun{{Project: "alpha", Policy: "nightly", Jail: "web", Err: "the backup node did not answer",
		At: time.Now().Add(-time.Hour)}}}
	admin.has.Store(true)
	service.SetBackupAdmin(s, admin)
	cs := recentChecks(s, g)
	if len(cs) != 1 || cs[0].Status != api.DoctorWarn || !strings.Contains(cs[0].Message, "policy nightly, jail web") ||
		!strings.Contains(cs[0].Message, "did not answer") {
		t.Fatalf("backup.recent after a restart: %+v", cs)
	}
	s.BackupResult("alpha", "nightly", "db", errors.New("disk full")) // a new failure adds to the recorded one
	if cs := recentChecks(s, g); len(cs) != 1 || !strings.Contains(cs[0].Message, "jail web") || !strings.Contains(cs[0].Message, "jail db") {
		t.Fatalf("%+v", cs)
	}
	s.BackupResult("alpha", "nightly", "web", nil)
	s.BackupResult("alpha", "nightly", "db", nil)
	if cs := recentChecks(s, g); len(cs) != 0 {
		t.Fatalf("the backups worked again and doctor still warns: %+v", cs)
	}
}
