package service_test

import (
	"testing"

	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/sdk/api"
)

// destroy_newer destroys snapshots: it is accepted only together with confirm_data_loss, before any work starts.
func TestRollbackDestroyNewerNeedsTheConfirmation(t *testing.T) {
	_, s := newEnv(t)
	seedJail(t, s, "web")
	admin := as(globalAdmin, dtest.SeedProject)
	for _, rb := range []api.JailRollback{{Scope: api.RollbackRoot, DestroyNewer: true}, {Scope: api.RollbackAll, Snapshot: "s1", DestroyNewer: true}} {
		_, err := s.RollbackJail(admin, "web", rb)
		wantCode(t, err, api.CodeDataLoss)
	}
}

// Scope root goes back to the snapshot of the last upgrade and takes no snapshot name: the request is refused at once,
// before an operation starts, not answered with a root rollback to another snapshot than the one named.
func TestRollbackRootRefusesASnapshot(t *testing.T) {
	_, s := newEnv(t)
	seedJail(t, s, "web")
	admin := as(globalAdmin, dtest.SeedProject)
	// the request is wrong whatever else it carries: invalid comes first, before the questions of data loss (as the fake)
	for _, rb := range []api.JailRollback{
		{Scope: "", Snapshot: "s1", ConfirmDataLoss: true},
		{Scope: api.RollbackRoot, Snapshot: "s1", ConfirmDataLoss: true},
		{Scope: api.RollbackRoot, Snapshot: "s1", DestroyNewer: true},
	} {
		_, err := s.RollbackJail(admin, "web", rb)
		wantCode(t, err, api.CodeInvalid)
	}
}
