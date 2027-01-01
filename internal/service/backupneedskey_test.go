package service_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/service"
	"jailops.net/jailops/sdk/api"
)

// keyAdmin is the key side of a host that has a backup section; the other calls are not made here. KeyStatus stands
// for a backup node that does not answer: it waits, and counts that it was asked.
type keyAdmin struct {
	service.BackupAdmin
	has      atomic.Bool
	schedule string
	asked    atomic.Int32
}

func (k *keyAdmin) HasKey() bool          { return k.has.Load() }
func (k *keyAdmin) StateSchedule() string { return k.schedule }
func (k *keyAdmin) ScheduledFailures(context.Context) ([]service.FailedRun, error) {
	return nil, nil
}

func (k *keyAdmin) KeyStatus(ctx context.Context) (api.BackupKeyStatus, error) {
	k.asked.Add(1)
	select {
	case <-ctx.Done():
	case <-time.After(3 * time.Second):
	}
	return api.BackupKeyStatus{Status: "present"}, nil
}

func nightly() api.BackupPolicy {
	return api.BackupPolicy{Metadata: api.ObjectMeta{Name: "nightly"}, Spec: api.BackupPolicySpec{Selector: map[string]string{"all": ""},
		Targets: []string{"vault"}, Schedule: "0 3 * * *", Retention: api.RetentionPolicy{Last: 3}}}
}

// keyChecks returns the backup.key checks of doctor.
func keyChecks(s *service.Service, ctx context.Context) []api.DoctorCheck {
	var out []api.DoctorCheck
	for _, c := range s.Doctor(ctx).Checks {
		if c.Name == "backup.key" {
			out = append(out, c)
		}
	}
	return out
}

// A policy is refused while the host has no backup key, with the way to make one; with the key it is created. A policy
// that was stored before still lists, reads, renames and deletes without the key, and doctor says once what is missing.
func TestBackupPolicyNeedsTheKey(t *testing.T) {
	_, s := newEnv(t)
	g := as(globalAdmin, "")
	alpha := as(globalAdmin, dtest.SeedProject)
	if _, err := s.CreateTarget(g, api.BackupTarget{Metadata: api.ObjectMeta{Name: "vault"}, Spec: api.BackupTargetSpec{Kind: "directory", Path: "/backups/vault"}}); err != nil {
		t.Fatal(err)
	}
	// a policy that exists from before the rule: no backup section, so nothing is asked
	if _, err := s.CreateBackupPolicy(alpha, nightly()); err != nil {
		t.Fatal(err)
	}

	admin := &keyAdmin{schedule: "0 3 * * *"}
	service.SetBackupAdmin(s, admin)

	other := nightly()
	other.Metadata.Name = "weekly"
	_, err := s.CreateBackupPolicy(alpha, other)
	wantCode(t, err, api.CodeInvalid)
	if ae, ok := err.(*api.Error); !ok || !strings.Contains(ae.Hint, "jailops backup key create") || !strings.Contains(ae.Hint, "jailops backup key import") {
		t.Fatalf("hint: %v", err)
	}
	cur, err := s.GetBackupPolicy(alpha, "nightly")
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.UpdateBackupPolicy(alpha, "nightly", cur, cur.Metadata.Generation)
	wantCode(t, err, api.CodeInvalid)
	_, err = s.PatchBackupPolicy(alpha, "nightly", map[string]any{"spec": map[string]any{"schedule": "0 4 * * *"}}, service.AnyGeneration)
	wantCode(t, err, api.CodeInvalid)

	// reading and listing work, and doctor names the missing key once, with the state backup that does not run
	if l, err := s.ListBackupPolicies(alpha, nil); err != nil || len(l) != 1 {
		t.Fatalf("%v %v", l, err)
	}
	cs := keyChecks(s, g)
	if len(cs) != 1 || cs[0].Status != api.DoctorWarn || !strings.Contains(cs[0].Hint, "backup key create") ||
		!strings.Contains(cs[0].Message, `state_schedule "0 3 * * *"`) {
		t.Fatalf("backup.key checks: %+v", cs)
	}
	// renaming changes no spec and needs no key, like deleting
	doRename(t, s)(s.RenameBackupPolicy(alpha, "nightly", renameOpts("daily")))
	doRename(t, s)(s.RenameBackupPolicy(alpha, "daily", renameOpts("nightly")))

	// with the key it works
	admin.has.Store(true)
	if _, err := s.CreateBackupPolicy(alpha, other); err != nil {
		t.Fatal(err)
	}
	cur, _ = s.GetBackupPolicy(alpha, "nightly")
	if _, err := s.UpdateBackupPolicy(alpha, "nightly", cur, cur.Metadata.Generation); err != nil {
		t.Fatal(err)
	}
	if cs := keyChecks(s, g); len(cs) != 0 {
		t.Fatalf("doctor still complains: %+v", cs)
	}

	// the key is gone again (a host that lost it): deleting still works
	admin.has.Store(false)
	if err := s.DeleteBackupPolicy(alpha, "nightly", service.AnyGeneration); err != nil {
		t.Fatal(err)
	}
	// a backup target never needs the key: a host that lost it enrols the node to import the key from the escrow
	if _, err := s.CreateTarget(g, api.BackupTarget{Metadata: api.ObjectMeta{Name: "vault2"}, Spec: api.BackupTargetSpec{Kind: "directory", Path: "/backups/v2"}}); err != nil {
		t.Fatal(err)
	}
}

// With state_schedule off (a host that only dumps its state to a directory) doctor does not speak of a state backup.
func TestBackupKeyDoctorWithoutStateSchedule(t *testing.T) {
	_, s := newEnv(t)
	service.SetBackupAdmin(s, &keyAdmin{})
	cs := keyChecks(s, as(globalAdmin, ""))
	if len(cs) != 1 || strings.Contains(cs[0].Message, "state") || !strings.Contains(cs[0].Message, "a backup policy cannot be created") {
		t.Fatalf("backup.key checks: %+v", cs)
	}
}

// The key check reads only whether the host holds the key: a backup node that does not answer delays neither a
// policy write nor doctor, because the escrow status it would give is not needed.
func TestBackupKeyCheckDoesNotAskTheNode(t *testing.T) {
	_, s := newEnv(t)
	g := as(globalAdmin, "")
	alpha := as(globalAdmin, dtest.SeedProject)
	if _, err := s.CreateTarget(g, api.BackupTarget{Metadata: api.ObjectMeta{Name: "vault"}, Spec: api.BackupTargetSpec{Kind: "directory", Path: "/backups/vault"}}); err != nil {
		t.Fatal(err)
	}
	admin := &keyAdmin{}
	admin.has.Store(true)
	service.SetBackupAdmin(s, admin)
	t0 := time.Now()
	if _, err := s.CreateBackupPolicy(alpha, nightly()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PatchBackupPolicy(alpha, "nightly", map[string]any{"spec": map[string]any{"schedule": "0 4 * * *"}}, service.AnyGeneration); err != nil {
		t.Fatal(err)
	}
	if cs := keyChecks(s, g); len(cs) != 0 {
		t.Fatalf("%+v", cs)
	}
	if n := admin.asked.Load(); n != 0 || time.Since(t0) > 2*time.Second {
		t.Fatalf("the node was asked %d times (%v)", n, time.Since(t0))
	}
}
