package priv

import (
	"context"
	"strings"
	"testing"

	"jailops.net/jailops/internal/sys/zfs"
	"jailops.net/jailops/sdk/api"
)

// A registered root that was not there when the helper started (its pool was not imported) is inactive. Registering it
// again verifies it once more: while it is away the answer is why, and once it is back the root is usable again, without
// a restart of the helper.
func TestRegisterAgainVerifiesAnInactiveRoot(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	adm := WithAdmin(ctx, "alice")
	e.root("tank/second")
	if err := e.local.RegisterStorage(adm, "tank/second"); err != nil {
		t.Fatal(err)
	}
	// the host boots without it
	if err := e.zfs.Destroy(ctx, "tank/second", zfs.DestroyOpts{Recursive: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.local.ReloadRoots(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.local.ZFS().Exists(ctx, "tank/second/projects"); !api.IsCode(err, api.CodeForbidden) {
		t.Fatalf("below an inactive root: %v", err)
	}
	err := e.local.RegisterStorage(adm, "tank/second")
	if err == nil || api.IsCode(err, api.CodeAlreadyExists) || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("registering a root that is away again: %v, want why it is away", err)
	}
	// zpool import
	e.root("tank/second")
	if err := e.local.RegisterStorage(adm, "tank/second"); err != nil {
		t.Fatalf("registering the root again after it came back: %v", err)
	}
	if _, err := e.local.ZFS().Exists(ctx, "tank/second/projects"); err != nil {
		t.Fatalf("the root is still not usable after it came back: %v", err)
	}
	if err := e.local.RegisterStorage(adm, "tank/second"); !api.IsCode(err, api.CodeAlreadyExists) {
		t.Errorf("an active root registered again: %v", err)
	}
}
