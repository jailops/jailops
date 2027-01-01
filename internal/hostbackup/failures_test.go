package hostbackup

import (
	"testing"
	"time"

	"jailops.net/jailops/sdk/api"
)

// The failure of a scheduled run stands in the catalog until a newer run of the same policy, jail, kind and target
// works; deferred runs (busy, maintenance) and runs started by hand do not count.
func TestScheduledFailuresComeFromTheCatalog(t *testing.T) {
	r := newRig(t, rigOpts{noKey: true, noGen: true})
	t0 := time.Date(2026, 3, 1, 3, 0, 0, 0, time.UTC)
	put := func(id, policy, jail, kind string, ok, scheduled bool, code api.Code, at time.Duration) {
		run := Run{ID: id, Kind: kind, Policy: policy, Project: "shop", Jail: jail, Scheduled: scheduled, OK: ok, Code: code,
			Started: t0.Add(at), Finished: t0.Add(at + time.Minute)}
		if !ok {
			run.Error = "node unreachable"
		}
		if err := r.cat.PutRun(bg, run); err != nil {
			t.Fatal(err)
		}
	}
	put("1", "nightly", "web", RunBackup, false, true, api.CodeInternal, 0)       // failed ...
	put("2", "nightly", "web", RunBackup, true, false, "", time.Hour)             // ... a run by hand does not clear it
	put("3", "nightly", "web", RunBackup, false, true, api.CodeBusy, 2*time.Hour) // deferred
	put("4", "nightly", "db", RunBackup, false, true, api.CodeInternal, 0)        // failed ...
	put("5", "nightly", "db", RunBackup, true, true, "", time.Hour)               // ... and worked the next night
	put("6", "weekly", "db", RunDrill, false, true, api.CodeInvalid, 0)           // a failed restore test
	fails, err := r.svc.ScheduledFailures(bg)
	if err != nil {
		t.Fatal(err)
	}
	if len(fails) != 2 || fails[0].ID != "1" && fails[1].ID != "1" || fails[0].ID != "6" && fails[1].ID != "6" {
		t.Fatalf("failures: %+v", fails)
	}
}
