package priv

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

// A short command run with a terminal must deliver its whole output however fast it exits (FreeBSD hangs a terminal up
// when its session leader exits and dropped the output of `echo hi` in 3 to 30% of the runs; session_leader.go).
func TestTTYSessionDeliversTheOutputOfAShortCommand(t *testing.T) {
	const runs = 300
	lost := 0
	for i := 0; i < runs; i++ {
		s, err := startSession(context.Background(), "/bin/echo", []string{"hello-from-the-tty"}, ExecOpts{TTY: true}, func() {})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan string, 1)
		go func() { b, _ := io.ReadAll(s.Stdout()); done <- string(b) }()
		_, _ = s.Wait()
		select {
		case out := <-done:
			if !strings.Contains(out, "hello-from-the-tty") {
				lost++
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the output never ended")
		}
		_ = s.Close()
	}
	if lost > 0 {
		t.Fatalf("the output was lost in %d of %d runs", lost, runs)
	}
}

// The command of a terminal session holds the terminal and nothing else of the helper: not the leader's release and
// report pipes, and not the master of its own or of another session's terminal. Whatever runs in the jail could otherwise
// name the helper a process group to kill, or read and type into a terminal.
func TestTTYSessionCommandHoldsOnlyTheTerminal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	other, err := startSession(ctx, "/bin/sleep", []string{"30"}, ExecOpts{TTY: true}, func() {})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel() // kills the group and ends the session
		_, _ = other.Wait()
		other.Close()
	}()
	go func() { _, _ = io.Copy(io.Discard, other.Stdout()) }()
	// up to well past the other session's master, the highest descriptor of the helper
	script := fmt.Sprintf(`for f in $(seq 3 %d); do (: >&$f) 2>/dev/null && echo "fd $f open"; done; echo checked`, max(64, other.mfd+8))
	s, err := startSession(ctx, "/bin/sh", []string{"-c", script}, ExecOpts{TTY: true}, func() {})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	done := make(chan string, 1)
	go func() { b, _ := io.ReadAll(s.Stdout()); done <- string(b) }()
	_, _ = s.Wait()
	select {
	case out := <-done:
		if !strings.Contains(out, "checked") || strings.Contains(out, "open") {
			t.Errorf("the command of a terminal session holds more than the terminal: %q", out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the output never ended")
	}
}
