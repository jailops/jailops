package cli_test

import (
	"strings"
	"testing"

	"jailops.net/jailops/internal/cli"
)

func manyHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.seed()
	for _, n := range []string{"web1", "web2", "db"} {
		h.run("", "create", n, "--image", "freebsd-15", "--network", "lan", "--storage", "default")
		h.run("", "start", n)
	}
	h.run("", "label", "web1", "role=web")
	h.run("", "label", "web2", "role=web")
	h.run("", "label", "db", "role=db")
	h.run("", "create", "cold", "--image", "freebsd-15", "--network", "lan", "--storage", "default")
	h.run("", "label", "cold", "role=web")
	return h
}

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

func TestExecOnSeveralNamedJails(t *testing.T) {
	h := manyHarness(t)
	out, errs, code := h.run("", "exec", "web1", "web2", "--", "echo", "hello")
	if code != 0 {
		t.Fatalf("%d %q", code, errs)
	}
	got := lines(out)
	if len(got) != 2 {
		t.Fatalf("%q", out)
	}
	for _, want := range []string{"[web1] hello", "[web2] hello"} {
		found := false
		for _, l := range got {
			found = found || l == want
		}
		if !found {
			t.Errorf("no %q in %q", want, out)
		}
	}
	if !strings.Contains(errs, "exec: 2 ok") {
		t.Fatalf("summary: %q", errs)
	}
}

func TestExecOnALabel(t *testing.T) {
	h := manyHarness(t)
	out, errs, code := h.run("", "exec", "-l", "role=web", "--", "echo", "hi")
	if code != 0 {
		t.Fatalf("%d %q", code, errs)
	}
	// cold is stopped and was matched by the selector: skipped with a note, not a failure
	if strings.Contains(out, "[cold]") || !strings.Contains(errs, "1 skipped (cold: not running)") || !strings.Contains(errs, "2 ok") {
		t.Fatalf("%q %q", out, errs)
	}
	// without the "--": the command is everything after the flags
	if out, _, code = h.run("", "exec", "-l", "role=db", "echo", "x"); code != 0 || strings.TrimSpace(out) != "[db] x" {
		t.Fatalf("%d %q", code, out)
	}
	// all
	if _, errs, code = h.run("", "exec", "--all", "--", "echo", "x"); code != 0 || !strings.Contains(errs, "3 ok") {
		t.Fatalf("%d %q", code, errs)
	}
	// nothing matches
	if out, _, code = h.run("", "exec", "-l", "role=none", "--", "echo", "x"); code != 0 || !strings.Contains(out, "no jail matched") {
		t.Fatalf("%d %q", code, out)
	}
	// names and a selector together are refused
	if _, _, code = h.run("", "exec", "web1", "-l", "role=web", "--", "echo"); code != 2 {
		t.Fatalf("names and a selector: %d", code)
	}
}

func TestExecManyExitStatus(t *testing.T) {
	h := manyHarness(t)
	// a command that fails on every jail: the highest status wins
	_, errs, code := h.run("", "exec", "web1", "db", "--", "exit", "3")
	if code != 3 || !strings.Contains(errs, "2 failed") || !strings.Contains(errs, "web1: exit 3") {
		t.Fatalf("%d %q", code, errs)
	}
	// a jail that cannot run it at all is a failure of JailOps, 125; a named stopped jail is one
	_, errs, code = h.run("", "exec", "web1", "cold", "ghost", "--", "echo", "x")
	if code != cli.ExitNotRun || !strings.Contains(errs, "1 ok") || !strings.Contains(errs, "cold: not running") || !strings.Contains(errs, "ghost:") {
		t.Fatalf("%d %q", code, errs)
	}
}

// A session the daemon ends (limits.exec_max, limits.exec_idle, a revoked credential) answers exit status -1 on the
// wire. The command did not finish, so that is a failure of JailOps: 125 on one jail and on many, never 0 and never
// the 255 of os.Exit(-1).
func TestExecSessionCutByTheDaemonIs125(t *testing.T) {
	h := manyHarness(t)
	for _, args := range [][]string{
		{"exec", "web1", "--", "exit", "-1"},
		{"exec", "web1", "--parallel", "1", "--", "exit", "-1"},
		{"exec", "web1", "db", "--", "exit", "-1"},
		{"exec", "-l", "role=web", "--", "exit", "-1"},
	} {
		_, errs, code := h.run("", args...)
		if code != cli.ExitNotRun {
			t.Errorf("%v: exit %d, want %d: %q", args, code, cli.ExitNotRun, errs)
		}
	}
	// the summary of several jails names the cut session
	_, errs, _ := h.run("", "exec", "web1", "db", "--", "exit", "-1")
	if !strings.Contains(errs, "2 failed") || !strings.Contains(errs, "web1: the daemon ended the session") {
		t.Fatalf("summary: %q", errs)
	}
	// a command's own status still wins when it is higher
	if _, _, code := h.run("", "exec", "web1", "db", "ghost", "--", "exit", "130"); code != 130 {
		t.Fatalf("own status: %d", code)
	}
}

func TestExecManyOutputIsPrefixedAndSeparated(t *testing.T) {
	h := manyHarness(t)
	out, errs, code := h.run("", "exec", "web1", "web2", "--", "stderr", "oops")
	if code != 0 || out != "" {
		t.Fatalf("stdout must be empty: %d %q", code, out)
	}
	for _, want := range []string{"[web1] oops", "[web2] oops"} {
		if !strings.Contains(errs, want+"\n") {
			t.Errorf("no %q in %q", want, errs)
		}
	}
}

func TestExecManyRefusesATerminalAndStdin(t *testing.T) {
	h := manyHarness(t)
	if _, _, code := h.run("", "exec", "-t", "web1", "web2", "--", "echo", "x"); code != 2 {
		t.Fatalf("-t with several jails: %d", code)
	}
	// stdin is not forwarded: cat sees the end of input at once
	out, _, code := h.run("typed\n", "exec", "web1", "web2", "--", "cat")
	if code != 0 || out != "" {
		t.Fatalf("%d %q", code, out)
	}
}

func TestExecManyParallelBound(t *testing.T) {
	h := manyHarness(t)
	if _, _, code := h.run("", "exec", "--parallel", "0", "web1", "web2", "--", "echo"); code != 2 {
		t.Fatalf("parallel 0: %d", code)
	}
	if _, _, code := h.run("", "exec", "--parallel", "1", "web1", "web2", "db", "--", "sleep", "30"); code != 0 {
		t.Fatalf("parallel 1: %d", code)
	}
	if p := h.srv.PeakExecs(); p != 1 {
		t.Fatalf("--parallel 1 ran %d at once", p)
	}
	if _, _, code := h.run("", "exec", "--parallel", "3", "web1", "web2", "db", "--", "sleep", "200"); code != 0 {
		t.Fatalf("parallel 3: %d", code)
	}
	if p := h.srv.PeakExecs(); p < 2 || p > 3 {
		t.Fatalf("--parallel 3 ran %d at once", p)
	}
	if _, _, code := h.run("", "exec", "--parallel", "99", "web1", "web2", "--", "echo"); code != 2 {
		t.Fatalf("parallel 99: %d", code)
	}
}

func TestExecManyDryRunRunsNothing(t *testing.T) {
	h := manyHarness(t)
	out, _, code := h.run("", "--dry-run", "exec", "web1", "web2", "--", "rm", "-rf", "/")
	if code != 0 || !strings.Contains(out, "dry-run") {
		t.Fatalf("%d %q", code, out)
	}
	for _, c := range h.srv.ExecCalls() {
		if len(c.Argv) > 0 && c.Argv[0] == "rm" {
			t.Fatal("dry-run ran the command")
		}
	}
}

func TestExecControlCharactersOfAJailAreNotPassedOn(t *testing.T) {
	h := manyHarness(t)
	out, _, _ := h.run("", "exec", "web1", "web2", "--", "echo", "a\x1b]0;owned\x07b")
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\x07") {
		t.Fatalf("%q", out)
	}
}

// Every command whose exit status is the status of a command run in a jail gives 125 when JailOps could not run it to
// its end, whatever name it is called by and however many jails it addresses: exec, jail exec and pkg.
func TestEveryExecCommandGives125WhenTheCommandDidNotRun(t *testing.T) {
	h := manyHarness(t)
	for _, args := range [][]string{
		{"exec", "web1", "--", "exit", "-1"},
		{"jail", "exec", "web1", "--", "exit", "-1"},
		{"jail", "exec", "web1", "db", "--", "exit", "-1"},
		{"exec", "ghost", "--", "true"},
		{"jail", "exec", "ghost", "--", "true"},
		{"jail", "exec", "cold", "--", "true"},
		{"pkg", "install", "ghost", "--", "nginx"},
		{"pkg", "install", "cold", "--", "nginx"},
		{"pkg", "install", "ghost", "cold", "--", "nginx"},
	} {
		if _, errs, code := h.run("", args...); code != cli.ExitNotRun {
			t.Errorf("%v: exit %d, want %d: %q", args, code, cli.ExitNotRun, errs)
		}
	}
	// the command's own status passes through on every name
	for _, args := range [][]string{{"exec", "web1", "--", "exit", "3"}, {"jail", "exec", "web1", "--", "exit", "3"}} {
		if _, _, code := h.run("", args...); code != 3 {
			t.Errorf("%v: exit %d, want 3", args, code)
		}
	}
	// a wrong invocation stays a usage error
	if _, _, code := h.run("", "jail", "exec", "web1", "-l", "role=web", "--", "true"); code != cli.ExitUsage {
		t.Errorf("usage: %d", code)
	}
}
