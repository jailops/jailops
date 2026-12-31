package service_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/service"
	"jailops.net/jailops/sdk/api"
)

// The database integrity check reads the whole database: doctor calls that arrive together share one run, a later call
// gets its result, and a call that cannot wait for a run says so instead of holding the request.
func TestDoctorSharesOneIntegrityCheck(t *testing.T) {
	e := dtest.New(t, dtest.Options{})
	e.Seed()
	s := e.D.Service()
	var runs atomic.Int32
	release := make(chan struct{})
	defer service.SetDBIntegrityCheck(func(ctx context.Context) ([]string, error) {
		runs.Add(1)
		<-release
		return nil, nil
	})()
	reader := service.Actor{Name: "mon", Kind: "token", Perm: api.PermReadonly, Global: true}
	integrity := func(r api.DoctorReport) api.DoctorStatus {
		for _, c := range r.Checks {
			if c.Name == "db.integrity" {
				return c.Status
			}
		}
		return ""
	}

	// a call whose deadline comes first does not wait for the run
	short, cancel := context.WithTimeout(as(reader, ""), 100*time.Millisecond)
	start := time.Now()
	if st := integrity(s.Doctor(short)); st != api.DoctorUnknown || time.Since(start) > 5*time.Second {
		t.Fatalf("db.integrity %q after %v while a check runs", st, time.Since(start))
	}
	cancel()
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if st := integrity(s.Doctor(as(reader, ""))); st != api.DoctorOK {
				t.Errorf("db.integrity %q", st)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if st := integrity(s.Doctor(as(reader, ""))); st != api.DoctorOK {
		t.Fatalf("db.integrity %q", st)
	}
	if n := runs.Load(); n != 1 {
		t.Fatalf("%d integrity checks for six doctor calls", n)
	}
}

// A check that failed to run (a busy database, a timeout, a panic) answers the calls that waited for it and is not kept:
// the next doctor call runs a new one.
func TestDoctorDoesNotKeepAFailedIntegrityRun(t *testing.T) {
	e := dtest.New(t, dtest.Options{})
	e.Seed()
	s := e.D.Service()
	var runs atomic.Int32
	defer service.SetDBIntegrityCheck(func(ctx context.Context) ([]string, error) {
		switch runs.Add(1) {
		case 1:
			return nil, errors.New("database is locked")
		case 2:
			panic("the check broke")
		}
		return nil, nil
	})()
	reader := service.Actor{Name: "mon", Kind: "token", Perm: api.PermReadonly, Global: true}
	integrity := func() api.DoctorStatus {
		ctx, cancel := context.WithTimeout(as(reader, ""), 5*time.Second)
		defer cancel()
		for _, c := range s.Doctor(ctx).Checks {
			if c.Name == "db.integrity" {
				return c.Status
			}
		}
		return ""
	}
	for i, want := range []api.DoctorStatus{api.DoctorFail, api.DoctorFail, api.DoctorOK, api.DoctorOK} {
		if got := integrity(); got != want {
			t.Fatalf("call %d: db.integrity %q, want %q", i+1, got, want)
		}
	}
	if n := runs.Load(); n != 3 {
		t.Fatalf("%d runs, want 3 (the success is kept)", n)
	}
}
