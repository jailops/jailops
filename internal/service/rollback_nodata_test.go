package service_test

import (
	"testing"

	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/sdk/api"
)

// A data rollback of a jail without a delegated dataset has nothing to roll back: it is refused, before the question of
// data loss, instead of reporting a success that changed nothing.
func TestDataRollbackWithoutDelegatedDatasetIsRefused(t *testing.T) {
	_, s := newEnv(t)
	ctx := as(globalAdmin, dtest.SeedProject)
	op, err := s.CreateJail(ctx, dtest.WebJail("web"))
	mustOp(t, s, op, err)
	op, err = s.CreateSnapshot(ctx, "web", api.JailSnapshot{Metadata: api.ObjectMeta{Name: "s1"}})
	mustOp(t, s, op, err)
	for _, confirm := range []bool{false, true} {
		_, err = s.RollbackJail(ctx, "web", api.JailRollback{Scope: api.RollbackData, Snapshot: "s1", ConfirmDataLoss: confirm})
		wantCode(t, err, api.CodeInvalid)
	}
	// scope all still rolls the root back
	op, err = s.RollbackJail(ctx, "web", api.JailRollback{Scope: api.RollbackAll, Snapshot: "s1", ConfirmDataLoss: true})
	mustOp(t, s, op, err)
}
