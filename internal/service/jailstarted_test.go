package service

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"jailops.net/jailops/internal/sys/jailos"
)

// A jail that already runs when the daemon starts gets its start time from the oldest process in it; a jail the daemon
// started itself keeps the time it recorded, and a jail without processes or one ps fails for stays without one.
func TestRunningJailsGetTheirStartTimeAtDaemonStart(t *testing.T) {
	s := cpusetService(t, "4", nil, pinnedJail("web", ""), pinnedJail("db", ""), pinnedJail("cache", ""), pinnedJail("queue", ""))
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	jf := jailos.NewFake()
	jf.Put(jailos.Jail{JID: 7, Name: "alpha_web"})
	jf.Put(jailos.Jail{JID: 8, Name: "alpha_db"})
	jf.Put(jailos.Jail{JID: 9, Name: "alpha_cache"})  // no process: ps exits 1 without a message
	jf.Put(jailos.Jail{JID: 10, Name: "alpha_queue"}) // ps fails, after it printed a line
	s.d.Jails = jf
	// the host's own processes are older than any jail: a reading that counts them gives every jail the boot time
	host := PSHost{Procs: []PSProc{{JID: 0, Etimes: 86400}, {JID: 0, Etimes: 86000}, {JID: 7, Etimes: 120}, {JID: 7, Etimes: 3600}, {JID: 7, Etimes: 5}}}
	s.d.HostExec = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "ps" {
			t.Errorf("%s %v", name, args)
		}
		if slices.Contains(args, "8") {
			t.Error("the start time the daemon recorded is asked again")
		}
		if slices.Contains(args, "10") {
			return []byte("99999\n"), errors.New("ps: exit status 2")
		}
		return host.Run(args...)
	}
	mine := now.Add(-time.Minute)
	s.status["alpha_db"] = jailRuntime{startedAt: mine}
	s.recoverStartTimes(context.Background())
	if got := s.status["alpha_web"].startedAt; !got.Equal(now.Add(-time.Hour)) {
		t.Fatalf("web: %v", got)
	}
	if got := s.status["alpha_db"].startedAt; !got.Equal(mine) {
		t.Fatalf("db: %v", got)
	}
	if got := s.status["alpha_cache"].startedAt; !got.IsZero() {
		t.Fatalf("cache: %v", got)
	}
	if got := s.status["alpha_queue"].startedAt; !got.IsZero() {
		t.Fatalf("queue: %v", got)
	}
}
