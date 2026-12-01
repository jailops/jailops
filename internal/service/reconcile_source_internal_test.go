package service

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"jailops.net/jailops/internal/lifecycle/fakes"
	"jailops.net/jailops/internal/state"
	"jailops.net/jailops/internal/store"
	"jailops.net/jailops/sdk/api"
)

// noWrites is a file store that cannot write: the pipe numbers cannot be saved.
type noWrites struct{ *fakes.Files }

func (noWrites) WriteAtomic(context.Context, string, []byte) error { return errors.New("disk full") }

// pipeSvc is a service that keeps its pipe numbers in files, with the jail p_web, which has a limit on its first device.
func pipeSvc(t *testing.T, files FS) *Service {
	t.Helper()
	st, err := state.Open(t.TempDir(), state.Options{})
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(t.TempDir(), "db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Deps{State: st, DB: db, JournalDir: t.TempDir(), HostUUID: "h", StateDir: t.TempDir(), Files: files})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close(); db.Close(); st.Close() })
	s.mu.Lock()
	s.jails["p_web"] = &jailEntry{jail: api.Jail{Metadata: api.ObjectMeta{Name: "web", Project: "p", UUID: "33333333-3333-4333-8333-333333333333"},
		Spec: api.JailSpec{Network: []api.NetworkAttach{{Network: "lan", Egress: "10M"}}}}}
	s.mu.Unlock()
	return s
}

// A desired state whose pipe numbers cannot be given says so: an empty list of pipes would have the loop take every
// pipe for unwanted.
func TestDesiredSaysWhenThePipesAreNotKnown(t *testing.T) {
	d, err := pipeSvc(t, noWrites{fakes.NewFiles(nil)}).Desired(bg)
	if err != nil {
		t.Fatal(err)
	}
	if d.PipesProblem == "" || len(d.Pipes) != 0 {
		t.Fatalf("problem %q, pipes %+v", d.PipesProblem, d.Pipes)
	}
	d, err = pipeSvc(t, fakes.NewFiles(nil)).Desired(bg)
	if err != nil || d.PipesProblem != "" || len(d.Pipes) != 1 {
		t.Fatalf("%v: problem %q, pipes %+v", err, d.PipesProblem, d.Pipes)
	}
}

// LockPipes gives the numbers given to a limit and holds the lock that gives them until it is released.
func TestLockPipesHoldsTheNumbers(t *testing.T) {
	s := pipeSvc(t, fakes.NewFiles(nil))
	_, want, err := s.shapingPlan()
	if err != nil || len(want) != 1 {
		t.Fatalf("%v %+v", err, want)
	}
	inUse, unlock := s.LockPipes(bg)
	if len(inUse) != 1 || !inUse[want[0].Number] {
		t.Fatalf("in use %v, want %d", inUse, want[0].Number)
	}
	if s.pipes.mu.TryLock() {
		t.Fatal("the numbers can be given while the lock is held")
	}
	unlock()
	if !s.pipes.mu.TryLock() {
		t.Fatal("the lock was not released")
	}
	s.pipes.mu.Unlock()
}

// What cannot be read is an error, not an empty answer: the loop then leaves the object alone.
func TestTheReadsOfOneObjectSayWhatCannotBeRead(t *testing.T) {
	s := newSvc(t)
	// objects whose stored specs do not decode
	if _, err := newKindStore[string](s, api.KindNetwork, api.ScopeFleet, "network", "/api/v1/networks").create(bg, api.ObjectMeta{Name: "bad"}, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := newKindStore[string](s, api.KindWireGuard, api.ScopeFleet, "wireguard", "/api/v1/wireguard").create(bg, api.ObjectMeta{Name: "bad"}, "x"); err != nil {
		t.Fatal(err)
	}
	sets := newProjectKindStore[string](s, api.KindAddressSet, api.ScopeFleet, "address-set", "/api/v1/firewall/address-sets").p("p")
	if _, err := sets.create(bg, api.ObjectMeta{Name: "bad"}, "x"); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.jails["p_web"] = &jailEntry{jail: api.Jail{Metadata: api.ObjectMeta{Name: "web", Project: "p"}}}
	s.mu.Unlock()
	if n, err := s.NetworksDesired(bg); err == nil {
		t.Fatalf("networks that cannot be read gave %+v", n)
	}
	if w, err := s.WireGuardDesired(bg); err == nil {
		t.Fatalf("tunnels that cannot be read gave %+v", w)
	}
	if j, found, err := s.JailDesired(bg, "p_web"); err == nil {
		t.Fatalf("a jail whose sets cannot be read gave %v %+v", found, j)
	}
}
