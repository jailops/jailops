package service_test

import (
	"context"
	"strings"
	"testing"

	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/service"
	"jailops.net/jailops/sdk/api"
)

// keyAdmin answers the key status of a host that has a backup section; the other calls are not made here.
type keyAdmin struct {
	service.BackupAdmin
	status string
}

func (k *keyAdmin) KeyStatus(context.Context) (api.BackupKeyStatus, error) {
	return api.BackupKeyStatus{Status: k.status}, nil
}

func nightly() api.BackupPolicy {
	return api.BackupPolicy{Metadata: api.ObjectMeta{Name: "nightly"}, Spec: api.BackupPolicySpec{Selector: map[string]string{"all": ""},
		Targets: []string{"vault"}, Schedule: "0 3 * * *", Retention: api.RetentionPolicy{Last: 3}}}
}

// A policy is refused while the host has no backup key, with the way to make one; with the key it is created. A policy
// that was stored before still lists, reads and deletes without the key, and doctor says once what is missing.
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

	admin := &keyAdmin{status: "none"}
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

	// reading and listing work, and doctor names the missing key once
	if l, err := s.ListBackupPolicies(alpha, nil); err != nil || len(l) != 1 {
		t.Fatalf("%v %v", l, err)
	}
	n := 0
	for _, c := range s.Doctor(g).Checks {
		if c.Name == "backup.key" {
			n++
			if c.Status != api.DoctorWarn || !strings.Contains(c.Hint, "backup key create") {
				t.Fatalf("%+v", c)
			}
		}
	}
	if n != 1 {
		t.Fatalf("backup.key checks: %d", n)
	}

	// with the key it works
	admin.status = "present"
	if _, err := s.CreateBackupPolicy(alpha, other); err != nil {
		t.Fatal(err)
	}
	cur, _ = s.GetBackupPolicy(alpha, "nightly")
	if _, err := s.UpdateBackupPolicy(alpha, "nightly", cur, cur.Metadata.Generation); err != nil {
		t.Fatal(err)
	}
	for _, c := range s.Doctor(g).Checks {
		if c.Name == "backup.key" {
			t.Fatalf("doctor still complains: %+v", c)
		}
	}

	// the key is gone again (a host that lost it): deleting still works
	admin.status = "none"
	if err := s.DeleteBackupPolicy(alpha, "nightly", service.AnyGeneration); err != nil {
		t.Fatal(err)
	}
	// a backup target never needs the key: a host that lost it enrols the node to import the key from the escrow
	if _, err := s.CreateTarget(g, api.BackupTarget{Metadata: api.ObjectMeta{Name: "vault2"}, Spec: api.BackupTargetSpec{Kind: "directory", Path: "/backups/v2"}}); err != nil {
		t.Fatal(err)
	}
}
