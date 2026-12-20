package priv

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"jailops.net/jailops/sdk/api"
)

// After pkg(8) replaced the helper's binary, the old helper runs on and the kernel no longer knows a path for it: on
// FreeBSD os.Executable answers ENOENT. A session with a terminal must still start: the path is the one looked up when
// the helper started (production host: "start session: no such file or directory" for every jailops shell).
func TestTTYSessionStartsAfterTheHelperBinaryWasReplaced(t *testing.T) {
	saved := lookupExecutable
	lookupExecutable = func() (string, error) { return "", syscall.ENOENT }
	t.Cleanup(func() { lookupExecutable = saved })
	s, err := startSession(context.Background(), "/bin/echo", []string{"still-a-shell"}, ExecOpts{TTY: true}, func() {})
	if err != nil {
		t.Fatalf("a session with a terminal after the binary was replaced: %v", err)
	}
	defer s.Close()
	done := make(chan string, 1)
	go func() { b, _ := io.ReadAll(s.Stdout()); done <- string(b) }()
	if code, err := s.Wait(); err != nil || code != 0 {
		t.Fatalf("exit %d, %v", code, err)
	}
	select {
	case out := <-done:
		if !strings.Contains(out, "still-a-shell") {
			t.Fatalf("output %q", out)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the output never ended")
	}
}

// When the binary is gone (or could not be found when the helper started), the answer says what to do instead of a
// bare "no such file or directory", and names no path.
func TestTTYSessionWithoutTheHelperBinarySaysRestart(t *testing.T) {
	savedExe, savedErr := helperExe, helperExeErr
	t.Cleanup(func() { helperExe, helperExeErr = savedExe, savedErr })
	missing := filepath.Join(t.TempDir(), "jailops-priv")
	for name, set := range map[string]func(){
		"removed since the start": func() { helperExe, helperExeErr = missing, nil },
		"not found at the start":  func() { helperExe, helperExeErr = "", syscall.ENOENT },
	} {
		t.Run(name, func(t *testing.T) {
			set()
			released := false
			_, err := startSession(context.Background(), "/bin/echo", []string{"x"}, ExecOpts{TTY: true}, func() { released = true })
			var ae *api.Error
			if !errors.As(err, &ae) || ae.Code != api.CodeVersionSkew || !strings.Contains(ae.Hint, "service jailopsd restart") {
				t.Fatalf("got %v", err)
			}
			if strings.Contains(ae.Message, missing) || released {
				t.Fatalf("names the path or released the slot itself: %v", ae)
			}
			// a session without a terminal has no leader and still works
			s, err := startSession(context.Background(), "/bin/echo", []string{"x"}, ExecOpts{}, func() {})
			if err != nil {
				t.Fatalf("a session without a terminal: %v", err)
			}
			go func() { _, _ = io.Copy(io.Discard, s.Stdout()) }()
			go func() { _, _ = io.Copy(io.Discard, s.Stderr()) }()
			_, _ = s.Wait()
			_ = s.Close()
		})
	}
}

// An older helper starts the leader from the binary of a newer release after an upgrade: what it passes must keep
// meaning the same thing. Change it only together with an answer for the helper of the release before.
func TestSessionLeaderProtocolIsStable(t *testing.T) {
	if sessionLeaderArg != "__jailops-session-leader" {
		t.Fatalf("sessionLeaderArg changed to %q: the running helper of the release before still passes the old one", sessionLeaderArg)
	}
	var reps []leaderReport
	readLeaderReport(strings.NewReader("pgid 42\nexit 3\n"), func(r leaderReport) { reps = append(reps, r) })
	if len(reps) != 2 || reps[1] != (leaderReport{pgid: 42, exitCode: 3, exited: true}) {
		t.Fatalf("reports %+v", reps)
	}
}
