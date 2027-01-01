package state

import (
	"testing"
	"time"

	"jailops.net/jailops/sdk/api"
)

// The snapshot before a delete (a zfs snapshot through the root helper, up to 30 seconds when the pool is slow) is taken
// before the store is locked: every read of the state, the API's and the reconcile loop's, goes on meanwhile.
func TestDeleteSnapshotHoldsNoLock(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{})
	s := open(t, t.TempDir(), Options{Hooks: Hooks{BeforeDestructive: func(api.Kind, string) error {
		close(entered)
		<-release
		return nil
	}}})
	gone, other := NewUUID(), NewUUID()
	mustApply(t, s, put(api.KindNetwork, "gone", gone, 0, `{}`))
	mustApply(t, s, put(api.KindNetwork, "other", other, 0, `{}`))
	done := make(chan error, 1)
	go func() { _, err := s.Apply(del(api.KindNetwork, gone, 1)); done <- err }()
	<-entered
	read := make(chan error, 1)
	go func() { _, err := s.Get(api.KindNetwork, other); read <- err }()
	select {
	case err := <-read:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("a read of another object waited for the snapshot of a delete")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(api.KindNetwork, gone); !api.IsCode(err, api.CodeNotFound) {
		t.Fatalf("the object is still there: %v", err)
	}
}

// An object that changes while its snapshot is taken: a delete that names the generation it read is refused, one that
// does not takes a new snapshot, so the snapshot always holds what was deleted.
func TestDeleteOfAnObjectThatChangedDuringTheSnapshot(t *testing.T) {
	for _, expect := range []int64{1, AnyGeneration} {
		var s *Store
		calls := 0
		u := NewUUID()
		s = open(t, t.TempDir(), Options{Hooks: Hooks{BeforeDestructive: func(api.Kind, string) error {
			calls++
			if calls == 1 { // another writer changes the object meanwhile
				if _, err := s.Apply(put(api.KindNetwork, "n", u, 1, `{"v":2}`)); err != nil {
					t.Error(err)
				}
			}
			return nil
		}}})
		mustApply(t, s, put(api.KindNetwork, "n", u, 0, `{}`))
		_, err := s.Apply(del(api.KindNetwork, u, expect))
		if expect == 1 {
			if !api.IsCode(err, api.CodePreconditionFailed) {
				t.Fatalf("a delete of generation 1 after the object changed: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if calls != 2 {
			t.Fatalf("the snapshot was taken %d times; the object changed after the first", calls)
		}
	}
}

// A delete that cannot happen (no such object, a stale generation) takes no snapshot.
func TestRefusedDeleteTakesNoSnapshot(t *testing.T) {
	calls := 0
	s := open(t, t.TempDir(), Options{Hooks: Hooks{BeforeDestructive: func(api.Kind, string) error { calls++; return nil }}})
	u := NewUUID()
	mustApply(t, s, put(api.KindNetwork, "n", u, 0, `{}`))
	if _, err := s.Apply(del(api.KindNetwork, NewUUID(), 0)); !api.IsCode(err, api.CodeNotFound) {
		t.Fatal(err)
	}
	if _, err := s.Apply(del(api.KindNetwork, u, 7)); !api.IsCode(err, api.CodePreconditionFailed) {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("%d snapshots for deletes that were refused", calls)
	}
}
