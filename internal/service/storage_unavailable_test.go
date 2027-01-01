package service_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"jailops.net/jailops/internal/daemon"
	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/priv"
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
	if priv.AdminFrom(ctx) == nil {
		return api.Errorf(api.CodeForbidden, "registering a storage root needs the admin assertion")
	}
	if r.gone.Load() && strings.HasPrefix(ds, "tank/bulk") {
		return api.Errorf(api.CodeNotFound, "pool %q is not imported", "tank")
	}
	return nil
}

func (r *helperRegistrar) UnregisterStorage(context.Context, string) error { return nil }

// bulkHost is a host with a second storage, bulk, which a project may use, and a jail on each storage.
func bulkHost(t *testing.T, autostart bool) (*dtest.Env, *atomic.Bool) {
	t.Helper()
	return bulkHostAt(t, autostart, "")
}

// bulkHostAt is bulkHost with the dataset of bulk mounted at mountpoint ("": where ZFS puts it by its name).
func bulkHostAt(t *testing.T, autostart bool, mountpoint string) (*dtest.Env, *atomic.Bool) {
	t.Helper()
	return bulkHostFull(t, autostart, mountpoint, &atomic.Bool{}, false)
}

// bulkHostWith is bulkHost whose ZFS answers as if the pool of bulk were away while gone is set.
func bulkHostWith(t *testing.T, gone *atomic.Bool) (*dtest.Env, *atomic.Bool) {
	t.Helper()
	return bulkHostFull(t, false, "", gone, true)
}

func bulkHostFull(t *testing.T, autostart bool, mountpoint string, gone *atomic.Bool, wrap bool) (*dtest.Env, *atomic.Bool) {
	t.Helper()
	o := dtest.Options{Registrar: &helperRegistrar{gone: gone}}
	if wrap {
		o.Clients = func(c *daemon.Clients) { c.ZFS = absentPool{Client: c.ZFS, root: "tank/bulk", gone: gone} }
	}
	e := dtest.New(t, o)
	e.Seed()
	s := e.D.Service()
	g := as(globalAdmin, dtest.SeedProject)
	props := map[string]string{}
	if mountpoint != "" {
		props["mountpoint"] = mountpoint
	}
	if err := e.ZFS.Create(context.Background(), zfs.CreateOpts{Name: "tank/bulk", Props: props}); err != nil {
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

// waitStorageCause waits until doctor's storage.available says want (the retries run in the daemon's own loop).
func waitStorageCause(t *testing.T, s *service.Service, want string) api.DoctorCheck {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, _ := doctorCheck(s.Doctor(as(globalAdmin, "")), "storage.available")
		if strings.Contains(c.Message, want) {
			return c
		}
		if time.Now().After(deadline) {
			t.Fatalf("storage.available never said %q: %+v", want, c)
		}
		time.Sleep(50 * time.Millisecond)
	}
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
	c := waitStorageCause(t, s, "not imported")
	if c.Status != api.DoctorFail || !strings.Contains(c.Message, "bulk") {
		t.Fatalf("doctor does not name the storage that cannot be read: %+v", c)
	}
	// a refresh of the registry for a caller without the admin assertion (a project's rename) keeps the cause
	if err := s.RefreshJails(as(alphaOnly, dtest.SeedProject)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if c := waitStorageCause(t, s, "not imported"); strings.Contains(c.Message, "admin assertion") {
		t.Fatalf("the cause was replaced by the caller's refusal: %+v", c)
	}

	// datasets a restore replaced on the default storage are said, and do not hide that bulk could not be read
	if err := e2.ZFS.Create(context.Background(), zfs.CreateOpts{Name: "tank/jailops/projects/" + dtest.SeedProject + "/jails/web.replaced-1"}); err != nil {
		t.Fatal(err)
	}
	var st []api.DoctorStatus
	for _, c := range s.Doctor(as(globalAdmin, "")).Checks {
		if c.Name == "storage.leftovers" {
			st = append(st, c.Status)
		}
	}
	if !slices.Contains(st, api.DoctorUnknown) || !slices.Contains(st, api.DoctorInfo) {
		t.Errorf("storage.leftovers with a replaced dataset and a storage that cannot be read: %v, want info and unknown", st)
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
	t.Run("mounted by its name", func(t *testing.T) { storageComesBack(t, "") })
	// the mountpoint of a storage whose pool is away cannot be read: it is read again when the pool is back
	t.Run("mounted elsewhere", func(t *testing.T) { storageComesBack(t, filepath.Join(t.TempDir(), "srv-bulk")) })
}

func storageComesBack(t *testing.T, mountpoint string) {
	e, gone := bulkHostAt(t, true, mountpoint)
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

// A storage that goes away while the daemon runs keeps its jails listed with the problem said once, however often the
// registry is read again; a jail that is gone when the storage is back leaves the list.
func TestStorageThatGoesAwayWhileRunning(t *testing.T) {
	gone := &atomic.Bool{}
	e, _ := bulkHostWith(t, gone)
	s := e.D.Service()
	gone.Store(true)
	for range 3 {
		if err := s.RefreshJails(as(globalAdmin, "")); err != nil {
			t.Fatal(err)
		}
	}
	j, err := s.GetJail(as(globalAdmin, dtest.SeedProject), "db")
	if err != nil {
		t.Fatalf("the jail of the storage that went away is not listed: %v", err)
	}
	var msg string
	for _, c := range j.Status.Conditions {
		if c.Type == "Healthy" {
			msg = c.Message
		}
	}
	if n := strings.Count(msg, "storage unavailable"); n != 1 {
		t.Fatalf("the problem is said %d times: %q", n, msg)
	}
	// meanwhile the jail was destroyed by hand
	if err := e.ZFS.Destroy(context.Background(), "tank/bulk/projects/"+dtest.SeedProject+"/jails/db", zfs.DestroyOpts{Recursive: true}); err != nil {
		t.Fatal(err)
	}
	gone.Store(false)
	s.RetryStorages(as(globalAdmin, ""))
	if got := jailNames(t, s); len(got) != 1 || got[0] != "web" {
		t.Fatalf("jails after the storage came back without db: %v", got)
	}
}

// The jails of a storage that comes back start as the boot would have started them: a dependency first, also one
// without autostart of its own.
func TestStorageThatComesBackStartsInBootOrder(t *testing.T) {
	e, gone := bulkHost(t, false)
	s := e.D.Service()
	g := as(globalAdmin, dtest.SeedProject)
	dep := dtest.WebJail("dep")
	dep.Spec.Storage = "bulk"
	app := dtest.WebJail("app")
	app.Spec.Storage = "bulk"
	app.Spec.Boot.Autostart = true
	app.Spec.Boot.Depends = []string{"dep"}
	for _, j := range []api.Jail{dep, app} {
		op, err := s.CreateJail(g, j)
		mustOp(t, s, op, err)
	}
	e.Stop()
	gone.Store(true)
	if err := os.WriteFile(filepath.Join(e.Cfg.StateDir, "boot-id"), []byte("{ sec = 1600000000, usec = 0 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e2 := dtest.New(t, dtest.Options{Reuse: e, Registrar: &helperRegistrar{gone: gone},
		Clients: func(c *daemon.Clients) { c.ZFS = absentPool{Client: c.ZFS, root: "tank/bulk", gone: gone} }})
	firstPass(t, e2)
	before := len(e2.Jails.Calls())
	gone.Store(false)
	e2.D.Service().RetryStorages(as(globalAdmin, ""))
	deadline := time.Now().Add(30 * time.Second)
	for !running(t, e2, "app") {
		if time.Now().After(deadline) {
			t.Fatal("the jail with autostart on the storage that came back did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
	var started []string
	for _, c := range e2.Jails.Calls()[before:] {
		if c.Op == "create" {
			started = append(started, c.Name)
		}
	}
	if strings.Join(started, " ") != dtest.SeedProject+"_dep "+dtest.SeedProject+"_app" {
		t.Fatalf("started: %v, want dep, then app", started)
	}
}
