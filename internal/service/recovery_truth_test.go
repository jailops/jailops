package service_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/plan"
	"jailops.net/jailops/internal/service"
	"jailops.net/jailops/internal/sys/zfs"
	"jailops.net/jailops/sdk/api"
)

const webContainer = "tank/jailops/projects/alpha/jails/web"

// journalRun writes what a daemon that died in the middle of a run leaves in the journal: the record of the plan and
// the request it was started with.
func journalRun(t *testing.T, e *dtest.Env, rec plan.Record, req string) {
	t.Helper()
	dir := filepath.Join(e.Cfg.DataDir, "journal")
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	name := strings.ReplaceAll(rec.ID, "/", "~")
	if err := os.WriteFile(filepath.Join(dir, name+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if req != "" {
		if err := os.WriteFile(filepath.Join(dir, name+".req"), []byte(req), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func journalHas(e *dtest.Env, id string) bool {
	_, err := os.Stat(filepath.Join(e.Cfg.DataDir, "journal", strings.ReplaceAll(id, "/", "~")+".json"))
	return err == nil
}

func outcomeOf(s *service.Service, run string) (service.RecoveryOutcome, bool) {
	for _, o := range s.Recovered() {
		if o.Run == run {
			return o, true
		}
	}
	return service.RecoveryOutcome{}, false
}

func doctorLines(s *service.Service, name string) []api.DoctorCheck {
	var out []api.DoctorCheck
	for _, c := range s.Doctor(as(globalAdmin, "")).Checks {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

// A daemon killed (or a host that lost power) while pkg changed the base packages of a running jail leaves a root
// whose base may be of two releases. The recovery says so instead of "rolled back": nothing undoes pkg's work. The
// jail carries it as a condition, its update history has the failed upgrade, the record leaves the journal so the
// upgrade can be run again, and the jail is not started at boot on that root.
// The same holds when the plan cannot be rebuilt (a record of another release's steps).
func TestRecoveryOfAnUpgradeCutOffInThePackages(t *testing.T) {
	for _, steps := range []string{
		"prefetch snapshot write-repo-conf pkg-update note-upgrading pkg-upgrade verify-release verify-deps clean-work settle verify-sums restart-pending health-check",
		"prefetch snapshot pkg-upgrade health-check",
	} {
		t.Run(strconv.Itoa(len(strings.Fields(steps)))+" steps", func(t *testing.T) { upgradeCutOff(t, strings.Fields(steps)) })
	}
}

func upgradeCutOff(t *testing.T, steps []string) {
	e, s := newEnv(t)
	seedJail(t, s, "web")
	e.Stop()
	// an earlier upgrade in the history: the newest record must be the cut off one
	if err := os.MkdirAll(filepath.Join(e.Cfg.StateDir, "updates"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.Cfg.StateDir, "updates", "alpha_web.json"), []byte(`[{"id":"upd-1","jail":"web","project":"alpha","kind":"os","result":"success","started_at":"2026-01-01T00:00:00Z","finished_at":"2026-01-01T00:01:00Z"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	// pkg was running
	k := slices.Index(steps, "pkg-upgrade") + 1
	journalRun(t, e, plan.Record{ID: "upgrade/alpha_web", Plan: "upgrade-jail alpha_web", Steps: steps, Begun: k, Done: k - 1, State: plan.StateRunning},
		`{"kind":"upgrade","jail":"alpha_web","stamp":"300","upgrade":{"release":"15.1-RELEASE","Stamp":"300"},"state":{"was_running":true,"base_change":true}}`)
	if err := e.ZFS.Set(context.Background(), webContainer, map[string]string{"jailops:upgrade_interrupted": "15.1-RELEASE"}); err != nil {
		t.Fatal(err)
	}
	e2 := dtest.New(t, dtest.Options{Reuse: e})
	s2 := e2.D.Service()
	o, ok := outcomeOf(s2, "upgrade/alpha_web")
	if !ok || o.Action != api.RecoveryNeedsAttention || !strings.Contains(o.Detail, "two releases") {
		t.Fatalf("the recovery of an upgrade cut off in its packages: %+v (all: %+v)", o, s2.Recovered())
	}
	if journalHas(e2, "upgrade/alpha_web") {
		t.Fatal("the record stays in the journal and blocks the upgrade that finishes the run")
	}
	ctx := as(globalAdmin, dtest.SeedProject)
	j, err := s2.GetJail(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range j.Status.Conditions {
		if c.Type == "UpgradeIncomplete" && c.Reason == "Interrupted" && strings.Contains(c.Message, "15.1-RELEASE") && strings.Contains(c.Message, "jailops jail rollback web") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no condition names the interrupted upgrade: %+v", j.Status.Conditions)
	}
	hist, err := s2.UpdateHistory(ctx, "web")
	if err != nil || len(hist) != 2 || hist[0].Result != api.UpdateRecoveryNeeded {
		t.Fatalf("the update history does not have the cut off upgrade: %+v %v", hist, err)
	}
	if l := doctorLines(s2, "jail.upgrade_state"); len(l) != 1 || l[0].Status != api.DoctorFail || !strings.Contains(l[0].Message, "two releases") {
		t.Fatalf("doctor: %+v", l)
	}
	// the boot pass does not start the jail on a root of two releases
	if err := s2.StartJail(context.Background(), "alpha_web"); !api.IsCode(err, api.CodePreconditionFailed) || !strings.Contains(err.Error(), "two releases") {
		t.Fatalf("autostart on a half-upgraded root: %v", err)
	}
	if _, up, _ := e2.Jails.Get(context.Background(), "alpha_web"); up {
		t.Fatal("the jail was started")
	}
}

// An upgrade cut off after it changed packages is never "rolled back": nothing undoes pkg. After the release was
// recorded (the ports packages, the health check) the base is complete, and the recovery says what did not finish.
func TestRecoveryOfAnUpgradeCutOffAfterTheBase(t *testing.T) {
	for _, tc := range []struct{ steps, at string }{
		{"prefetch snapshot write-repo-conf pkg-update note-upgrading pkg-upgrade verify-release verify-deps clean-work settle verify-sums record-release restart-pending health-check", "health-check"},
		{"snapshot ports restart-pending health-check", "ports"},
	} {
		t.Run(tc.at, func(t *testing.T) {
			e, s := newEnv(t)
			seedJail(t, s, "web")
			e.Stop()
			steps := strings.Fields(tc.steps)
			k := slices.Index(steps, tc.at) + 1
			journalRun(t, e, plan.Record{ID: "upgrade/alpha_web", Plan: "upgrade-jail alpha_web", Steps: steps, Begun: k, Done: k - 1, State: plan.StateRunning},
				`{"kind":"upgrade","jail":"alpha_web","stamp":"300","upgrade":{"Stamp":"300"},"state":{"was_running":true,"base_change":true}}`)
			e2 := dtest.New(t, dtest.Options{Reuse: e})
			s2 := e2.D.Service()
			o, _ := outcomeOf(s2, "upgrade/alpha_web")
			if o.Action != api.RecoveryNeedsAttention || !strings.Contains(o.Detail, "run the upgrade again") {
				t.Fatalf("%+v", o)
			}
			if journalHas(e2, "upgrade/alpha_web") {
				t.Fatal("the record stays and refuses the upgrade that finishes the run")
			}
			hist, _ := s2.UpdateHistory(as(globalAdmin, dtest.SeedProject), "web")
			if len(hist) == 0 || hist[0].Result != api.UpdateRecoveryNeeded {
				t.Fatalf("history: %+v", hist)
			}
		})
	}
}

// Whatever ends an upgrade operation (a refusal, a failure in any step, nothing to do), the jail's status is what its
// datasets say afterwards: a mark set or cleared during the run shows at once, not after the next restart.
func TestUpgradeLeavesTheStatusAsTheDatasetsSay(t *testing.T) {
	e, s := newEnv(t)
	seedJail(t, s, "web")
	ctx := as(globalAdmin, dtest.SeedProject)
	upgradeOnce := func() {
		op, err := s.UpgradeJail(ctx, "web", api.JailUpgrade{DryRun: true})
		if err == nil {
			wait(t, s, op)
		}
	}
	interrupted := func() bool {
		j, err := s.GetJail(ctx, "web")
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range j.Status.Conditions {
			if c.Type == "UpgradeIncomplete" && c.Reason == "Interrupted" {
				return true
			}
		}
		return false
	}
	// the run set the mark (a cut-off pkg step), the operation failed
	if err := e.ZFS.Set(context.Background(), webContainer, map[string]string{"jailops:upgrade_interrupted": "15.1-RELEASE"}); err != nil {
		t.Fatal(err)
	}
	upgradeOnce()
	if !interrupted() {
		t.Fatal("the status does not show the mark the run left")
	}
	// the run cleared it
	if err := e.ZFS.Inherit(context.Background(), webContainer, "jailops:upgrade_interrupted"); err != nil {
		t.Fatal(err)
	}
	upgradeOnce()
	if interrupted() {
		t.Fatal("the status keeps a mark the run cleared")
	}
}

// A root rollback that a crash cut off after the root went back is finished by the recovery, not dropped: the release
// of the snapshot is recorded on the root, and the used snapshot goes.
func TestRecoveryFinishesARootRollback(t *testing.T) {
	e, s := newEnv(t)
	seedJail(t, s, "web")
	bg := context.Background()
	if err := e.ZFS.Snapshot(bg, zfs.SnapshotOpts{Names: []string{webContainer + "@jo-pre-upgrade-100", webContainer + "/root@jo-pre-upgrade-100"},
		Props: map[string]string{"jailops:freebsd_version": "15.0-RELEASE-p2"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.ZFS.Set(bg, webContainer+"/root", map[string]string{"jailops:freebsd_version": "15.1-RELEASE"}); err != nil {
		t.Fatal(err)
	}
	e.Stop()
	journalRun(t, e, plan.Record{ID: "rollback/alpha_web", Plan: "rollback-jail alpha_web", Steps: []string{"rollback-root", "record-release", "drop-snapshots"}, Begun: 2, Done: 1, State: plan.StateRunning},
		`{"kind":"rollback","jail":"alpha_web","stamp":"200","rollback":{"scope":"root","confirm_data_loss":true,"Stamp":"200"},"state":{"was_running":false,"snapshot":"jo-pre-upgrade-100"}}`)
	e2 := dtest.New(t, dtest.Options{Reuse: e})
	s2 := e2.D.Service()
	if o, _ := outcomeOf(s2, "rollback/alpha_web"); o.Action != api.RecoveryCompleted {
		t.Fatalf("%+v (all: %+v)", o, s2.Recovered())
	}
	if v := propOf(t, e2, webContainer+"/root", "jailops:freebsd_version"); v != "15.0-RELEASE-p2" {
		t.Fatalf("the root records %q after the rollback was finished", v)
	}
	if ok, _ := e2.ZFS.Exists(bg, webContainer+"/root@jo-pre-upgrade-100"); ok {
		t.Fatal("the used snapshot stays")
	}
}

// A root rollback that had not begun when the daemon died is dropped: nothing was changed, and the operator repeats it.
func TestRecoveryDropsARootRollbackThatHadNotBegun(t *testing.T) {
	e, s := newEnv(t)
	seedJail(t, s, "web")
	bg := context.Background()
	if err := e.ZFS.Snapshot(bg, zfs.SnapshotOpts{Names: []string{webContainer + "@jo-pre-upgrade-100", webContainer + "/root@jo-pre-upgrade-100"},
		Props: map[string]string{"jailops:freebsd_version": "15.0-RELEASE-p2"}}); err != nil {
		t.Fatal(err)
	}
	e.Stop()
	journalRun(t, e, plan.Record{ID: "rollback/alpha_web", Plan: "rollback-jail alpha_web", Steps: []string{"rollback-root", "record-release", "drop-snapshots"}, State: plan.StateRunning},
		`{"kind":"rollback","jail":"alpha_web","stamp":"200","rollback":{"scope":"root","confirm_data_loss":true,"Stamp":"200"},"state":{"was_running":false,"snapshot":"jo-pre-upgrade-100"}}`)
	e2 := dtest.New(t, dtest.Options{Reuse: e})
	if o, _ := outcomeOf(e2.D.Service(), "rollback/alpha_web"); o.Action != api.RecoveryDropped {
		t.Fatalf("%+v", o)
	}
	if ok, _ := e2.ZFS.Exists(bg, webContainer+"/root@jo-pre-upgrade-100"); !ok {
		t.Fatal("a rollback nobody saw begin was carried out")
	}
}

func propOf(t *testing.T, e *dtest.Env, ds, p string) string {
	t.Helper()
	m, err := e.ZFS.Get(context.Background(), ds, p)
	if err != nil {
		t.Fatal(err)
	}
	if v := m[p].Value; v != "-" {
		return v
	}
	return ""
}

// A run whose jail does not exist any more has nothing left to undo: the recovery drops it, and a jail made again with
// that name starts. A record the recovery cannot resolve for a jail that exists names its file, and only a run of a
// kind JailOps 0.9.2 had sends the operator to 0.9.2.
func TestRecoveryDropsTheRunsOfAJailThatIsGone(t *testing.T) {
	e, _ := newEnv(t)
	seedJail(t, e.D.Service(), "web")
	e.Stop()
	journalRun(t, e, plan.Record{ID: "start/alpha_ghost", Plan: "start-jail alpha_ghost", Steps: []string{"mount", "heal-mounts", "render", "jail-start", "ready"}, Begun: 4, Done: 3, State: plan.StateRunning}, "")
	// an upgrade of a jail that exists, whose request was never written: nothing tells how to rebuild its plan
	journalRun(t, e, plan.Record{ID: "upgrade/alpha_web", Plan: "upgrade-jail alpha_web", Steps: []string{"snapshot"}, Begun: 1, State: plan.StateRunning}, "")
	e2 := dtest.New(t, dtest.Options{Reuse: e})
	s2 := e2.D.Service()
	if o, _ := outcomeOf(s2, "start/alpha_ghost"); o.Action != api.RecoveryDropped {
		t.Fatalf("the run of a jail that is gone: %+v", o)
	}
	if journalHas(e2, "start/alpha_ghost") {
		t.Fatal("the record of a jail that is gone stays in the journal")
	}
	alpha := as(globalAdmin, dtest.SeedProject)
	mkJail(t, e2, s2, alpha, dtest.WebJail("ghost"))
	op, err := s2.JailAction(alpha, "ghost", api.JailAction{Action: "start"})
	if err != nil {
		t.Fatal(err)
	}
	if got := wait(t, s2, op); got.Status != api.OpSuccess {
		t.Fatalf("a jail made again with the name of a dropped run: %+v", got.Error)
	}
	var journal []api.DoctorCheck
	for _, c := range doctorLines(s2, "operations.journal") {
		if c.Status == api.DoctorFail {
			journal = append(journal, c)
		}
	}
	if len(journal) != 1 || !strings.Contains(journal[0].Message, "upgrade/alpha_web") || strings.Contains(journal[0].Hint, "0.9.2") ||
		!strings.Contains(journal[0].Hint, "upgrade~alpha_web.json") {
		t.Fatalf("doctor: %+v", journal)
	}
}

// One journal file that cannot be read does not stop the recovery of the others: it is moved aside, logged and named
// by the doctor.
func TestRecoveryGoesOnPastAnUnreadableJournalFile(t *testing.T) {
	e, _ := newEnv(t)
	e.Stop()
	dir := filepath.Join(e.Cfg.DataDir, "journal")
	if err := os.WriteFile(filepath.Join(dir, "start~alpha_x.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	journalRun(t, e, plan.Record{ID: "start/alpha_ghost", Plan: "start-jail alpha_ghost", Steps: []string{"mount"}, Begun: 1, State: plan.StateRunning}, "")
	e2 := dtest.New(t, dtest.Options{Reuse: e})
	s2 := e2.D.Service()
	if _, ok := outcomeOf(s2, "start/alpha_ghost"); !ok {
		t.Fatalf("one unreadable journal file stopped the recovery of the others: %+v", s2.Recovered())
	}
	if _, err := os.Stat(filepath.Join(dir, "start~alpha_x.json")); err == nil {
		t.Fatal("the unreadable file is still a journal record")
	}
	if _, err := os.Stat(filepath.Join(dir, "start~alpha_x.json.corrupt")); err != nil {
		t.Fatalf("the unreadable file was not kept aside: %v", err)
	}
	warned := false
	for _, c := range doctorLines(s2, "operations.journal") {
		if c.Status == api.DoctorWarn && strings.Contains(c.Message, "start~alpha_x.json.corrupt") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("doctor does not name the unreadable file: %+v", doctorLines(s2, "operations.journal"))
	}
	if !strings.Contains(e2.Log(), "start~alpha_x.json") {
		t.Fatal("the unreadable file was not logged")
	}
}

// A volume whose copy from a host directory a crash cut off is half filled: the recovery takes it away, as a failed
// copy does, so that no half-filled volume passes for a complete one.
func TestRecoveryRemovesAVolumeWhoseCopyWasCutOff(t *testing.T) {
	e, s := newEnv(t)
	ctx := as(globalAdmin, dtest.SeedProject)
	// while the files are copied, the journal holds the run
	e.Files.HostTrees = map[string]map[string]string{siteDir: {"index.html": "<h1>hi</h1>"}}
	held := false
	e.Files.OnImport = func(string, string) { held = journalHas(e, "fill-volume/alpha_site") }
	op, err := s.CreateVolume(ctx, api.VolumeCreate{Metadata: api.ObjectMeta{Name: "site"}, FromDir: siteDir})
	mustOp(t, s, op, err)
	if !held {
		t.Fatal("the copy into the volume is not a journalled run: a crash would leave the half-filled volume as it is")
	}
	if journalHas(e, "fill-volume/alpha_site") {
		t.Fatal("the run of a finished copy stays in the journal")
	}
	e.Stop()
	journalRun(t, e, plan.Record{ID: "fill-volume/alpha_site", Plan: "fill-volume alpha_site", Steps: []string{"copy"}, Begun: 1, State: plan.StateRunning},
		`{"kind":"fill-volume","volume":{"Project":"alpha","Name":"site"}}`)
	e2 := dtest.New(t, dtest.Options{Reuse: e})
	s2 := e2.D.Service()
	if o, _ := outcomeOf(s2, "fill-volume/alpha_site"); o.Action != api.RecoveryRolledBack {
		t.Fatalf("%+v (all: %+v)", o, s2.Recovered())
	}
	if _, err := s2.GetVolume(ctx, "site"); !api.IsCode(err, api.CodeNotFound) {
		t.Fatalf("the half-filled volume stays: %v", err)
	}
	if ok, _ := e2.ZFS.Exists(context.Background(), "tank/jailops/projects/alpha/volumes/site"); ok {
		t.Fatal("its dataset stays")
	}
}

// The snapshots an export takes are removed by the export itself; a crash leaves them, pinning space and standing in the
// way of a rollback to an older snapshot. The start of the daemon removes them, and so does the housekeeping once they
// are older than a day (an export that runs now holds the jail).
func TestExportSnapshotsLeftByACrashAreSwept(t *testing.T) {
	e, s := newEnv(t)
	seedJail(t, s, "web")
	bg := context.Background()
	snap := func(age time.Duration) string {
		n := "jo-export-" + strconv.FormatInt(time.Now().Add(-age).Unix(), 10)
		if err := e.ZFS.Snapshot(bg, zfs.SnapshotOpts{Names: []string{webContainer + "/root@" + n}}); err != nil {
			t.Fatal(err)
		}
		return webContainer + "/root@" + n
	}
	left := snap(time.Hour)
	e.Stop()
	e2 := dtest.New(t, dtest.Options{Reuse: e})
	s2 := e2.D.Service()
	if ok, _ := e2.ZFS.Exists(bg, left); ok {
		t.Fatal("the start leaves the snapshot of a cut off export")
	}
	old, recent := snap(49*time.Hour), snap(time.Minute)
	// a pass skips a jail that the daemon's own work holds at that moment (a reconcile pass): the next one takes it
	for i := 0; ; i++ {
		s2.Housekeeping(bg)
		if ok, _ := e2.ZFS.Exists(bg, old); !ok {
			break
		}
		if i == 50 {
			t.Fatal("the housekeeping leaves an export snapshot two days old")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if ok, _ := e2.ZFS.Exists(bg, recent); !ok {
		t.Fatal("the housekeeping removed the snapshot of an export that may still run")
	}
}

// Each finding of the journal is its own doctor line: a rollback that did not complete, a run the recovery could not
// resolve and an unreadable file do not hide one another.
func TestDoctorJournalFindingsAreIndependent(t *testing.T) {
	e, _ := newEnv(t)
	e.Stop()
	journalRun(t, e, plan.Record{ID: "convert/alpha_a", Plan: "convert-jail alpha_a", Steps: []string{"x"}, Begun: 1, State: plan.StateFailed}, "")
	journalRun(t, e, plan.Record{ID: "convert/alpha_b", Plan: "convert-jail alpha_b", Steps: []string{"x"}, Begun: 1, State: plan.StateRunning}, "")
	if err := os.WriteFile(filepath.Join(e.Cfg.DataDir, "journal", "start~alpha_c.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	e2 := dtest.New(t, dtest.Options{Reuse: e})
	var failedRollback, unresolved, unreadable bool
	for _, c := range doctorLines(e2.D.Service(), "operations.journal") {
		switch {
		case c.Status == api.DoctorFail && strings.Contains(c.Message, "did not complete") && strings.Contains(c.Message, "convert/alpha_a"):
			failedRollback = true
		case c.Status == api.DoctorFail && strings.Contains(c.Message, "convert/alpha_b"):
			unresolved = true
		case c.Status == api.DoctorWarn && strings.Contains(c.Message, "start~alpha_c.json.corrupt"):
			unreadable = true
		case c.Status == api.DoctorOK:
			t.Errorf("an ok line next to findings: %+v", c)
		}
	}
	if !failedRollback || !unresolved || !unreadable {
		t.Fatalf("doctor: %+v", doctorLines(e2.D.Service(), "operations.journal"))
	}
}

// A copy into a new volume that cannot be journalled leaves no volume behind.
func TestVolumeFromDirLeavesNothingWhenTheRunCannotBeJournalled(t *testing.T) {
	e, s := newEnv(t)
	ctx := as(globalAdmin, dtest.SeedProject)
	e.Files.HostTrees = map[string]map[string]string{siteDir: {"index.html": "<h1>hi</h1>"}}
	// the request file of the run cannot be written: a directory stands where it goes
	if err := os.MkdirAll(filepath.Join(e.Cfg.DataDir, "journal", "fill-volume~alpha_site.req"), 0o700); err != nil {
		t.Fatal(err)
	}
	op, err := s.CreateVolume(ctx, api.VolumeCreate{Metadata: api.ObjectMeta{Name: "site"}, FromDir: siteDir})
	if err == nil {
		if got := wait(t, s, op); got.Status == api.OpSuccess {
			t.Fatal("the copy ran without its journal record")
		}
	}
	if _, err := s.GetVolume(ctx, "site"); !api.IsCode(err, api.CodeNotFound) {
		t.Fatalf("the empty volume stays: %v", err)
	}
	if ok, _ := e.ZFS.Exists(context.Background(), "tank/jailops/projects/alpha/volumes/site"); ok {
		t.Fatal("its dataset stays")
	}
}
