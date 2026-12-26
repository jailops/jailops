package priv

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"jailops.net/jailops/sdk/api"
)

// replacedHelperArg starts the test binary as a helper whose binary the test replaces under it.
const replacedHelperArg = "__jailops-test-replaced-helper"

func init() {
	if len(os.Args) > 1 && os.Args[1] == replacedHelperArg {
		os.Exit(runReplacedHelper())
	}
}

// runReplacedHelper looked its own binary up when it started (helperExe, as the helper does), says "ready", and starts
// one session with a terminal for each line on stdin, answering "ok <output>" or "err <code> <error>".
func runReplacedHelper() int {
	fmt.Println("ready")
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		fmt.Println(replacedHelperSession())
	}
	return 0
}

func replacedHelperSession() string {
	s, err := startSession(context.Background(), "/bin/echo", []string{"still-a-shell"}, ExecOpts{TTY: true}, func() {})
	if err != nil {
		var ae *api.Error
		if errors.As(err, &ae) {
			return fmt.Sprintf("err %s %s", ae.Code, ae.Message)
		}
		return fmt.Sprintf("err - %v", err)
	}
	defer s.Close()
	out := make(chan string, 1)
	go func() { b, _ := io.ReadAll(s.Stdout()); out <- string(b) }()
	if code, err := s.Wait(); err != nil || code != 0 {
		return fmt.Sprintf("err exit %d %v", code, err)
	}
	select {
	case o := <-out:
		return "ok " + strings.TrimSpace(o)
	case <-time.After(5 * time.Second):
		return "err - the output never ended"
	}
}

func copyExecutable(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o755); err != nil {
		t.Fatal(err)
	}
}

// After pkg(8) replaced the helper's binary, the old helper runs on and the kernel no longer knows a path for it: on
// FreeBSD os.Executable answers ENOENT (production host: "start session: no such file or directory" for every jailops
// shell). A helper started from a copy of the test binary has its copy replaced, as pkg(8) does (a new file renamed over
// the name), and must still start a session with a terminal, from the path it found at its start. Then the copy is
// removed, and the answer says to restart.
func TestTTYSessionStartsAfterTheHelperBinaryWasReplaced(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "jailops-priv")
	copyExecutable(t, self, bin)
	cmd := exec.Command(bin, replacedHelperArg)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("the helper: %v", err)
		}
	})
	answers := bufio.NewScanner(stdout)
	answer := func() string {
		t.Helper()
		if !answers.Scan() {
			t.Fatalf("the helper ended: %v", answers.Err())
		}
		return answers.Text()
	}
	session := func() string {
		t.Helper()
		if _, err := io.WriteString(stdin, "session\n"); err != nil {
			t.Fatal(err)
		}
		return answer()
	}
	if got := answer(); got != "ready" {
		t.Fatalf("the helper said %q", got)
	}
	copyExecutable(t, self, bin+".new")
	if err := os.Rename(bin+".new", bin); err != nil {
		t.Fatal(err)
	}
	if got := session(); got != "ok still-a-shell" {
		t.Fatalf("after the binary was replaced: %q", got)
	}
	if err := os.Remove(bin); err != nil {
		t.Fatal(err)
	}
	if got := session(); !strings.HasPrefix(got, "err "+string(api.CodeVersionSkew)+" ") || strings.Contains(got, bin) {
		t.Fatalf("after the binary was removed: %q", got)
	}
}

// The leader is started from the path the helper found at its start, not from what a lookup at session time answers.
func TestTTYSessionLeaderStartsFromTheBinaryFoundAtTheStart(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "jailops-priv")
	if err := os.Symlink(self, bin); err != nil {
		t.Fatal(err)
	}
	saved := helperExe
	t.Cleanup(func() { helperExe = saved })
	helperExe = newHelperBinary(func() (string, error) { return bin, nil })
	s, err := startSession(context.Background(), "/bin/echo", []string{"x"}, ExecOpts{TTY: true}, func() {})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	go func() { _, _ = io.Copy(io.Discard, s.Stdout()) }()
	if code, err := s.Wait(); err != nil || code != 0 {
		t.Fatalf("exit %d, %v", code, err)
	}
	if s.cmd.Path != bin {
		t.Fatalf("the leader was started from %s, want %s", s.cmd.Path, bin)
	}
}

// When the binary is gone (or could not be found when the helper started), the answer says what to do instead of a
// bare "no such file or directory", and names no path.
func TestTTYSessionWithoutTheHelperBinarySaysRestart(t *testing.T) {
	saved := helperExe
	t.Cleanup(func() { helperExe = saved })
	missing := filepath.Join(t.TempDir(), "jailops-priv")
	for name, b := range map[string]helperBinary{
		"removed since the start": newHelperBinary(func() (string, error) { return missing, nil }),
		"not found at the start":  newHelperBinary(func() (string, error) { return "", syscall.ENOENT }),
	} {
		t.Run(name, func(t *testing.T) {
			helperExe = b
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

// An older helper starts the leader from the binary of a newer release after an upgrade: what it passes and what the
// leader answers must keep meaning the same thing. The leader runs here as the helper starts it: the argument, the
// terminal as its controlling terminal on 0, 1 and 2, the release pipe on 3 and the report pipe on 4. Change any of it
// only together with an answer for the helper of the release before.
func TestSessionLeaderProtocolIsStable(t *testing.T) {
	if sessionLeaderArg != "__jailops-session-leader" {
		t.Fatalf("sessionLeaderArg changed to %q: the running helper of the release before still passes the old one", sessionLeaderArg)
	}
	var reps []leaderReport
	readLeaderReport(strings.NewReader("pgid 42\nexit 3\n"), func(r leaderReport) { reps = append(reps, r) })
	if len(reps) != 2 || reps[1] != (leaderReport{pgid: 42, exitCode: 3, exited: true}) {
		t.Fatalf("reports %+v", reps)
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	master, slave, err := openPTY()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	relR, relW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer relW.Close()
	repR, repW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer repR.Close()
	cmd := exec.Command(self, "__jailops-session-leader", "/bin/sh", "-c", "exit 3")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.ExtraFiles = []*os.File{relR, repW}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	err = cmd.Start()
	slave.Close()
	relR.Close()
	repW.Close()
	if err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	if err := repR.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	report := bufio.NewReader(repR)
	line := func() string {
		t.Helper()
		l, err := report.ReadString('\n')
		if err != nil {
			t.Fatalf("the report ended after %q: %v", l, err)
		}
		return l
	}
	first := line()
	n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(first, "pgid "), "\n"))
	if !strings.HasPrefix(first, "pgid ") || err != nil || n <= 0 || n == cmd.Process.Pid {
		t.Fatalf("first report %q, want \"pgid <the command's pid>\\n\"", first)
	}
	if got := line(); got != "exit 3\n" {
		t.Fatalf("second report %q, want \"exit 3\\n\"", got)
	}
	// the leader stays until the helper closes its end of the release pipe (the output was read)
	select {
	case err := <-exited:
		t.Fatalf("the leader ended before it was released: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	relW.Close()
	select {
	case err := <-exited:
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 3 {
			t.Fatalf("the leader ended with %v, want exit status 3", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the leader did not end after it was released")
	}
	if rest, err := io.ReadAll(report); err != nil || len(rest) != 0 {
		t.Fatalf("after the exit report: %q, %v", rest, err)
	}
}

// The helper signals only process groups of the session it started. A report of the leader is a line on a pipe; whatever
// group it names that is not in the leader's session (to kill(2), 1 is every process, 0 the helper's own group and -1 the
// process init) is never signalled, by the end of the session or by Signal.
func TestLeaderReportOfAForeignGroupIsNeverSignalled(t *testing.T) {
	var sent []int
	signalProcess = func(pid int, sig syscall.Signal) error { sent = append(sent, pid); return nil }
	t.Cleanup(func() { signalProcess = syscall.Kill })
	for _, pgid := range []int{1, 0, -1, syscall.Getpgrp()} {
		if err := signalGroup(pgid, syscall.SIGKILL); err == nil {
			t.Errorf("signalGroup(%d) was not refused", pgid)
		}
	}
	if len(sent) != 0 {
		t.Fatalf("refused groups were signalled: %v", sent)
	}
	// a leader of a session of its own, as the helper starts it
	leader := exec.Command("sleep", "30")
	leader.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := leader.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { leader.Process.Kill(); leader.Wait() })
	s := &localSession{pgid: leader.Process.Pid, cmdDone: make(chan struct{}), done: make(chan struct{})}
	for _, pgid := range []int{1, 0, -1, os.Getpid(), syscall.Getpgrp(), os.Getppid(), leader.Process.Pid} {
		s.leaderReported(leaderReport{pgid: pgid})
	}
	s.leaderReported(leaderReport{pgid: 1, exitCode: 0, exited: true})
	if g := s.commandGroup(); g != 0 {
		t.Fatalf("the session kept the reported group %d", g)
	}
	s.killGroup()
	if err := s.Signal(int(syscall.SIGTERM)); err != nil {
		t.Fatal(err)
	}
	for _, pid := range sent {
		if pid != -leader.Process.Pid {
			t.Errorf("signalled %d; only the leader's own group -%d may be", pid, leader.Process.Pid)
		}
	}
	if len(sent) != 2 {
		t.Errorf("signals %v, want the leader's group twice", sent)
	}
}
