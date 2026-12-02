package store

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"jailops.net/jailops/sdk/api"
)

// The database copy of the housekeeping (VACUUM INTO) must not hold up the writes of the daemon (operation steps, events,
// the audit entry of each request). This measures how long a write waits meanwhile, for a database
// with JAILOPS_STALL_ROWS audit rows (default 3000): it reports the copy time and the longest wait of a write made
// meanwhile, and fails when a write waited for a long copy. The copy runs on a reader connection since.
func TestVacuumIntoStallsWrites(t *testing.T) {
	rows := 3000
	if v, err := strconv.Atoi(os.Getenv("JAILOPS_STALL_ROWS")); err == nil && v > 0 {
		rows = v
	}
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "state.db"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i := 0; i < rows; i++ {
		_, err := s.Audit.Append(ctx, AuditEntry{Time: time.Now().UTC(), Actor: "admin", ActorKind: "user", Method: "POST",
			Route: "/api/v1/jails/{name}/start", Object: "/api/v1/jails/web" + strconv.Itoa(i%50), Result: "ok", Status: 200, Remote: "192.0.2.1",
			Detail: "a typical entry of the audit log, with some text in it so that the row is not tiny at all"})
		if err != nil {
			t.Fatal(err)
		}
	}
	// One measurement: a writer appends events without a pause while the copy runs. A write that is held by the copy
	// completes only after it, so the writes that complete while the copy runs tell whether the writer was held: none do
	// when it is (whatever the copy time and the machine), and many do when it is not, also when one write meets a
	// pause of the machine. The longest wait of a write that overlaps the copy is for the log.
	type write struct{ start, end time.Time }
	measure := func() (copyTime time.Duration, during int, longest time.Duration, copyDir string) {
		var (
			mu     sync.Mutex
			writes []write
			stop   = make(chan struct{})
			wg     sync.WaitGroup
			once   sync.Once
		)
		stopWriter := func() { once.Do(func() { close(stop); wg.Wait() }) }
		defer stopWriter() // also when VacuumInto fails and the test ends with Fatal: the writer must not outlive the store
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				w := write{start: time.Now()}
				if _, err := s.Events.Append(ctx, api.Event{Type: api.EventLifecycle, Timestamp: time.Now()}); err != nil {
					t.Error(err)
					return
				}
				w.end = time.Now()
				mu.Lock()
				writes = append(writes, w)
				mu.Unlock()
				time.Sleep(time.Millisecond)
			}
		}()
		time.Sleep(50 * time.Millisecond)
		copyDir = t.TempDir()
		from := time.Now()
		if err := s.VacuumInto(ctx, filepath.Join(copyDir, "copy.db")); err != nil {
			t.Fatal(err)
		}
		to := time.Now()
		stopWriter()
		copyTime = to.Sub(from)
		mu.Lock()
		defer mu.Unlock()
		for _, w := range writes {
			if w.end.After(from) && !w.end.After(to) {
				during++
			}
			if w.end.After(from) && w.start.Before(to) && w.end.Sub(w.start) > longest {
				longest = w.end.Sub(w.start)
			}
		}
		return copyTime, during, longest, copyDir
	}
	// The copy runs on a reader connection: a write made meanwhile does not wait for it. (On the writer connection no
	// write completed while it ran.) A write held by the copy is the failure and shows in every measurement; a pause of a
	// loaded machine does not repeat, so a measurement without writes during the copy is repeated and the test fails only
	// when all of three have none. There is no lower bound on the copy time: a held writer fails at any speed.
	const minDuring = 3
	var copyDir string
	for attempt := 1; ; attempt++ {
		copyTime, during, longest, dir := measure()
		copyDir = dir
		fi, _ := os.Stat(s.path)
		t.Logf("%d audit rows (database %.1f MiB): the copy took %v; %d writes completed during it, the longest wait of one was %v", rows, float64(fi.Size())/(1<<20), copyTime.Round(time.Millisecond), during, longest.Round(time.Millisecond))
		if during >= minDuring {
			break
		}
		if attempt == 3 {
			t.Errorf("only %d writes completed during a database copy of %v, in all %d measurements: the copy must not hold the writer", during, copyTime, attempt)
			break
		}
		t.Logf("measurement %d shows no writes during the copy: measured again (a pause of the machine is not repeated, a held writer is)", attempt)
	}
	if v, problems, err := OpenReadOnlyCheck(ctx, filepath.Join(copyDir, "copy.db")); err != nil || len(problems) > 0 || v == 0 {
		t.Fatalf("the copy: version %d problems %v err %v", v, problems, err)
	}
}
