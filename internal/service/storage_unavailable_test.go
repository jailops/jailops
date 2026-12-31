package service_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"jailops.net/jailops/internal/daemon"
	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/service"
	"jailops.net/jailops/internal/sys/zfs"
	"jailops.net/jailops/sdk/api"
)

// absentPool answers like the root helper for a storage root it could not verify (its pool was not imported when the
// helper started): every dataset below the root is outside every registered storage root. gone switches it.
type absentPool struct {
	zfs.Client
	root string
	gone *atomic.Bool
}

func (z absentPool) below(n string) bool {
	return z.gone.Load() && (n == z.root || strings.HasPrefix(n, z.root+"/"))
}

func (z absentPool) refuse(n string) error {
	return api.Errorf(api.CodeForbidden, "dataset %q is outside every registered storage root", n)
}

func (z absentPool) Exists(ctx context.Context, n string) (bool, error) {
	if z.below(n) {
		return false, z.refuse(n)
	}
	return z.Client.Exists(ctx, n)
}

func (z absentPool) Get(ctx context.Context, n string, props ...string) (map[string]zfs.Prop, error) {
	if z.below(n) {
		return nil, z.refuse(n)
	}
	return z.Client.Get(ctx, n, props...)
}

func (z absentPool) List(ctx context.Context, o zfs.ListOpts) ([]zfs.Dataset, error) {
	if z.below(o.Root) {
		return nil, z.refuse(o.Root)
	}
	return z.Client.List(ctx, o)
}

// helperRegistrar is the root helper's answer to a registration of a root it knows: while the pool is away the check of
// the root fails with the reason; once it is back the root is verified again and usable.
type helperRegistrar struct {
	service.LocalRegistrar
	gone *atomic.Bool
}

func (r *helperRegistrar) RegisterStorage(ctx context.Context, ds string) error {
	if r.gone.Load() && strings.HasPrefix(ds, "tank/bulk") {
		return api.Errorf(api.CodeNotFound, "pool %q is not imported", "tank")
	}
	return nil
}

func (r *helperRegistrar) UnregisterStorage(context.Context, string) error { return nil }

// bulkHost is a host with a second storage, bulk, which a project may use, and a jail on each storage.
func bulkHost(t *testing.T, autostart bool) (*dtest.Env, *atomic.Bool) {
	t.Helper()
	gone := &atomic.Bool{}
	e := dtest.New(t, dtest.Options{Registrar: &helperRegistrar{gone: gone}})
	e.Seed()
	s := e.D.Service()
	g := as(globalAdmin, dtest.SeedProject)
	if err := e.ZFS.Create(context.Background(), zfs.CreateOpts{Name: "tank/bulk"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateStorage(as(globalAdmin, ""), api.Storage{Metadata: api.ObjectMeta{Name: "bulk"}, Spec: api.StorageSpec{Dataset: "tank/bulk"}}); err != nil {
		t.Fatal(err)
	}
	p, err := s.GetProject(as(globalAdmin, ""), dtest.SeedProject)
	if err != nil {
		t.Fatal(err)
	}
	p.Spec.Storage = append(p.Spec.Storage, api.ProjectStorage{Storage: "bulk"})
	if _, err := s.UpdateProject(as(globalAdmin, ""), dtest.SeedProject, p, p.Metadata.Generation); err != nil {
		t.Fatal(err)
	}
	for name, storage := range map[string]string{"web": "default", "db": "bulk"} {
		j := dtest.WebJail(name)
		j.Spec.Storage = storage
		j.Spec.Boot.Autostart = autostart
		op, err := s.CreateJail(g, j)
		mustOp(t, s, op, err)
	}
	firstPass(t, e)
	return e, gone
}

func jailNames(t *testing.T, s *service.Service) []string {
	t.Helper()
	l, err := s.ListJails(as(globalAdmin, dtest.SeedProject), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, j := range l {
		out = append(out, j.Metadata.Name)
	}
	return out
}

// One storage that cannot be read when the daemon starts (its pool was not imported) hides only its own jails: the
// jails of the other storages are known, and doctor names the storage and why.
func TestUnreadableStorageHidesOnlyItsOwnJails(t *testing.T) {
	e, gone := bulkHost(t, false)
	e.Stop()
	gone.Store(true)
	e2 := dtest.New(t, dtest.Options{Reuse: e, Registrar: &helperRegistrar{gone: gone},
		Clients: func(c *daemon.Clients) { c.ZFS = absentPool{Client: c.ZFS, root: "tank/bulk", gone: gone} }})
	s := e2.D.Service()
	if got := jailNames(t, s); len(got) != 1 || got[0] != "web" {
		t.Fatalf("jails after a start with the pool of bulk away: %v, want [web]", got)
	}
	c, ok := doctorCheck(s.Doctor(as(globalAdmin, "")), "storage.available")
	if !ok || c.Status != api.DoctorFail || !strings.Contains(c.Message, "bulk") || !strings.Contains(c.Message, "not imported") {
		t.Fatalf("doctor does not name the storage that cannot be read: %+v", c)
	}
	if c, _ := doctorCheck(s.Doctor(as(globalAdmin, "")), "storage.leftovers"); c.Status == api.DoctorOK {
		t.Errorf("doctor says nothing is left over on a storage it could not read: %+v", c)
	}
}

// After a boot with one storage away, the jails with boot.autostart on the other storages start.
func TestUnreadableStorageAtBootStartsTheOthers(t *testing.T) {
	e, gone := bulkHost(t, true)
	e.Stop()
	gone.Store(true)
	if err := os.WriteFile(filepath.Join(e.Cfg.StateDir, "boot-id"), []byte("{ sec = 1600000000, usec = 0 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e2 := dtest.New(t, dtest.Options{Reuse: e, Registrar: &helperRegistrar{gone: gone},
		Clients: func(c *daemon.Clients) { c.ZFS = absentPool{Client: c.ZFS, root: "tank/bulk", gone: gone} }})
	deadline := time.Now().Add(30 * time.Second)
	for !running(t, e2, "web") {
		if time.Now().After(deadline) {
			t.Fatal("the jail with boot.autostart on the default storage did not start at boot while bulk was away")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A storage that comes back (the pool imported later) is read again without a restart: its jails are known again, and
// those with boot.autostart start when the boot they missed is the current one.
func TestStorageThatComesBackIsReadAgain(t *testing.T) {
	e, gone := bulkHost(t, true)
	e.Stop()
	gone.Store(true)
	if err := os.WriteFile(filepath.Join(e.Cfg.StateDir, "boot-id"), []byte("{ sec = 1600000000, usec = 0 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e2 := dtest.New(t, dtest.Options{Reuse: e, Registrar: &helperRegistrar{gone: gone},
		Clients: func(c *daemon.Clients) { c.ZFS = absentPool{Client: c.ZFS, root: "tank/bulk", gone: gone} }})
	firstPass(t, e2)
	s := e2.D.Service()
	s.RetryStorages(as(globalAdmin, ""))
	if got := jailNames(t, s); len(got) != 1 {
		t.Fatalf("jails while bulk is away: %v", got)
	}
	gone.Store(false) // zpool import
	s.RetryStorages(as(globalAdmin, ""))
	if got := jailNames(t, s); len(got) != 2 {
		t.Fatalf("the jails of bulk are not known again after its pool came back: %v", got)
	}
	if c, _ := doctorCheck(s.Doctor(as(globalAdmin, "")), "storage.available"); c.Status != api.DoctorOK {
		t.Errorf("doctor after the pool came back: %+v", c)
	}
	e2.D.Reconciler().Kick()
	deadline := time.Now().Add(30 * time.Second)
	for !running(t, e2, "db") {
		if time.Now().After(deadline) {
			t.Fatal("the jail with boot.autostart on the storage that came back did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
