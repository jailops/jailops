package service_test

import (
	"context"
	"testing"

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
	wantCode(t, s.DeleteImage(ctx, "fb", im.Metadata.Generation+7), api.CodePreconditionFailed)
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
	if got := comp(); got != c {
		t.Fatalf("a refused update changed the compression of the storage: %q, was %q", got, c)
	}
}
