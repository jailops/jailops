package service_test

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/service"
	"jailops.net/jailops/sdk/api"
)

// A request with a stale If-Match is refused before anything changes: a 412 means nothing happened. A destructive
// step (destroying the generations of an image or the dataset of a volume, resizing it, changing a property of a
// storage) comes after the check of the generation and of the incarnation, never before it.

func TestStaleIfMatchDeleteImageDestroysNothing(t *testing.T) {
	_, s := newEnv(t)
	ctx := as(globalAdmin, "")
	im, err := s.GetImage(ctx, "fb")
	if err != nil {
		t.Fatal(err)
	}
	before := len(im.Status.Generations)
	if before == 0 {
		t.Fatal("the seed has no generation")
	}
	err = s.DeleteImage(ctx, "fb", im.Metadata.Generation+7)
	wantCode(t, err, api.CodePreconditionFailed)
	wantGenerationDetail(t, err, im.Metadata.Generation)
	wantCode(t, s.DeleteImage(service.WithExpectedUUID(ctx, "00000000-0000-4000-8000-000000000000"), "fb", service.AnyGeneration), api.CodePreconditionFailed)
	after, err := s.GetImage(ctx, "fb")
	if err != nil {
		t.Fatalf("the image is gone after a refused delete: %v", err)
	}
	if len(after.Status.Generations) != before {
		t.Fatalf("a refused delete destroyed %d of %d generations", before-len(after.Status.Generations), before)
	}
}

func TestStaleIfMatchVolumeChangesNothing(t *testing.T) {
	e, s := newEnv(t)
	ctx := as(globalAdmin, dtest.SeedProject)
	newVolume(t, s, ctx, "maildir", api.VolumeSpec{Size: "5G"})
	v, err := s.GetVolume(ctx, "maildir")
	if err != nil {
		t.Fatal(err)
	}
	ds := v.Status.Dataset
	quota := func() string {
		p, err := e.ZFS.Get(context.Background(), ds, "quota")
		if err != nil {
			t.Fatal(err)
		}
		return p["quota"].Value
	}
	q := quota()
	in := v
	in.Spec.Size = "9G"
	_, err = s.UpdateVolume(ctx, "maildir", in, v.Metadata.Generation+3)
	wantCode(t, err, api.CodePreconditionFailed)
	if got := quota(); got != q {
		t.Fatalf("a refused update resized the volume: quota %q, was %q", got, q)
	}
	// a delete that names another incarnation is refused at once, and the dataset stays
	_, err = s.DeleteVolume(service.WithExpectedUUID(ctx, "00000000-0000-4000-8000-000000000000"), "maildir", service.AnyGeneration)
	wantCode(t, err, api.CodePreconditionFailed)
	if ok, _ := e.ZFS.Exists(context.Background(), ds); !ok {
		t.Fatal("a refused delete destroyed the dataset of the volume")
	}
}

func TestStaleIfMatchStorageChangesNothing(t *testing.T) {
	e, s := newEnv(t)
	ctx := as(globalAdmin, "")
	st, err := s.GetStorage(ctx, "default")
	if err != nil {
		t.Fatal(err)
	}
	comp := func() string {
		p, err := e.ZFS.Get(context.Background(), st.Spec.Dataset, "compression")
		if err != nil {
			t.Fatal(err)
		}
		return p["compression"].Value
	}
	c := comp()
	in := st
	in.Spec.Compression = "zstd"
	if c == "zstd" {
		in.Spec.Compression = "lz4"
	}
	_, err = s.UpdateStorage(ctx, "default", in, st.Metadata.Generation+3)
	wantCode(t, err, api.CodePreconditionFailed)
	wantGenerationDetail(t, err, st.Metadata.Generation)
	if got := comp(); got != c {
		t.Fatalf("a refused update changed the compression of the storage: %q, was %q", got, c)
	}
}

// The If-Match check of a request runs before its operation takes the lock. A delete that waits for the lock while the
// object is deleted and created again under its name must not destroy the new one: the operation checks again under the
// lock, against the incarnation the request checked.
func TestQueuedDeleteDestroysNoNewerVolume(t *testing.T) {
	e, s := newEnv(t)
	ctx := as(globalAdmin, dtest.SeedProject)
	newVolume(t, s, ctx, "maildir", api.VolumeSpec{})
	v, err := s.GetVolume(ctx, "maildir")
	if err != nil {
		t.Fatal(err)
	}
	release, err := service.HoldAsDaemonWork(s, service.VolumeLockKey(dtest.SeedProject, "maildir"))
	if err != nil {
		t.Fatal(err)
	}
	type res struct {
		op  api.Operation
		err error
	}
	done := make(chan res, 1)
	go func() {
		op, err := s.DeleteVolume(service.WithExpectedUUID(ctx, v.Metadata.UUID), "maildir", service.AnyGeneration)
		done <- res{op, err}
	}()
	time.Sleep(100 * time.Millisecond) // the delete has checked If-Match and waits for the lock
	if err := service.RecreateVolumeRecord(s, dtest.SeedProject, "maildir"); err != nil {
		t.Fatal(err)
	}
	release()
	r := <-done
	if r.err != nil {
		wantCode(t, r.err, api.CodePreconditionFailed)
	} else {
		failedWith(t, s, r.op, nil, api.CodePreconditionFailed)
	}
	if ok, _ := e.ZFS.Exists(context.Background(), v.Status.Dataset); !ok {
		t.Fatal("a queued delete destroyed the dataset of the newer volume")
	}
	if nv, err := s.GetVolume(ctx, "maildir"); err != nil || nv.Metadata.UUID == v.Metadata.UUID {
		t.Fatalf("the newer volume is gone or was never made: %v %v", nv.Metadata.UUID, err)
	}
}

func TestQueuedDeleteDestroysNoNewerJail(t *testing.T) {
	_, s := newEnv(t)
	ctx := as(globalAdmin, dtest.SeedProject)
	op, err := s.CreateJail(ctx, dtest.WebJail("web"))
	mustOp(t, s, op, err)
	j, err := s.GetJail(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	key := dtest.SeedProject + "_web"
	release, err := service.HoldAsDaemonWork(s, service.JailLockKey(key))
	if err != nil {
		t.Fatal(err)
	}
	type res struct {
		op  api.Operation
		err error
	}
	done := make(chan res, 1)
	go func() {
		op, err := s.DeleteJail(service.WithExpectedUUID(ctx, j.Metadata.UUID), "web", service.AnyGeneration)
		done <- res{op, err}
	}()
	time.Sleep(100 * time.Millisecond)
	service.SetJailUUID(s, key, "00000000-0000-4000-8000-000000000001")
	release()
	r := <-done
	if r.err != nil {
		wantCode(t, r.err, api.CodePreconditionFailed)
	} else {
		failedWith(t, s, r.op, nil, api.CodePreconditionFailed)
	}
	if _, err := s.GetJail(ctx, "web"); err != nil {
		t.Fatalf("a queued delete destroyed the newer jail: %v", err)
	}
}

// Two updates of a storage with the same generation: one wins, the other is refused before it sets anything on the host.
func TestConcurrentStorageUpdatesChangeTheHostOnce(t *testing.T) {
	e, s := newEnv(t)
	ctx := as(globalAdmin, "")
	st, err := s.GetStorage(ctx, "default")
	if err != nil {
		t.Fatal(err)
	}
	// both read the storage, then wait for the lock the reconcile pass holds, then take it one after the other
	release, err := service.HoldAsDaemonWork(s, service.StorageLockKey("default"))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, c := range []string{"zstd", "lz4"} {
		in := st
		in.Spec.Compression = c
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = s.UpdateStorage(ctx, "default", in, st.Metadata.Generation)
		}()
	}
	time.Sleep(100 * time.Millisecond)
	release()
	wg.Wait()
	won := -1
	for i, err := range errs {
		switch {
		case err == nil:
			won = i
		case !api.IsCode(err, api.CodePreconditionFailed) && !api.IsCode(err, api.CodeBusy):
			t.Fatalf("update %d: %v", i, err)
		}
	}
	if won < 0 {
		t.Fatalf("no update won: %v", errs)
	}
	p, _ := e.ZFS.Get(context.Background(), st.Spec.Dataset, "compression")
	if want := []string{"zstd", "lz4"}[won]; p["compression"].Value != want {
		t.Fatalf("the refused update changed the host: compression %q, the stored update set %q", p["compression"].Value, want)
	}
}

// wantGenerationDetail checks the 412 of a stale generation: it names the current generation in detail.generation and
// tells what to do, as every refused If-Match does.
func wantGenerationDetail(t *testing.T, err error, gen int64) {
	t.Helper()
	var ae *api.Error
	if !errors.As(err, &ae) || ae.Detail["generation"] != strconv.FormatInt(gen, 10) || ae.Hint == "" {
		t.Fatalf("the 412 lacks detail.generation %d or a hint: %+v", gen, ae)
	}
}

// Users, tokens and renames honour the incarnation of If-Match like every other object: a request that names the UUID of
// an object deleted and created again under the same name changes nothing.
func TestIfMatchIncarnationOfUsersTokensAndRenames(t *testing.T) {
	_, s := newEnv(t)
	g := as(globalAdmin, "")
	other := service.WithExpectedUUID(g, "00000000-0000-4000-8000-000000000002")
	created, err := s.CreateUser(g, api.UserCreate{Metadata: api.ObjectMeta{Name: "ann"}, Spec: api.UserSpec{Permission: api.PermAdmin, Global: true}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.UpdateUser(other, "ann", created.User, service.AnyGeneration)
	wantCode(t, err, api.CodePreconditionFailed)
	wantCode(t, s.DeleteUser(other, "ann", service.AnyGeneration), api.CodePreconditionFailed)
	wantCode(t, s.DeleteUser(g, "ann", created.User.Metadata.Generation+1), api.CodePreconditionFailed)
	if _, err := s.GetUser(g, "ann"); err != nil {
		t.Fatalf("a refused delete removed the user: %v", err)
	}
	if _, err := s.CreateToken(g, api.Token{Metadata: api.ObjectMeta{Name: "ci"}, Spec: api.TokenSpec{Permission: api.PermReadonly, Global: true}}); err != nil {
		t.Fatal(err)
	}
	wantCode(t, s.DeleteToken(other, "ci", service.AnyGeneration), api.CodePreconditionFailed)
	if _, err := s.GetToken(g, "ci"); err != nil {
		t.Fatalf("a refused delete revoked the token: %v", err)
	}
	// a rename checks the incarnation before it starts and again under its locks
	_, _, err = s.RenameUser(other, "ann", service.RenameOptions{NewName: "anna", Expect: service.AnyGeneration})
	wantCode(t, err, api.CodePreconditionFailed)
	if _, err := s.GetUser(g, "ann"); err != nil {
		t.Fatalf("a refused rename renamed the user: %v", err)
	}
	// the right incarnation goes through
	right := service.WithExpectedUUID(g, created.User.Metadata.UUID)
	if err := s.DeleteUser(right, "ann", service.AnyGeneration); err != nil {
		t.Fatal(err)
	}
}
