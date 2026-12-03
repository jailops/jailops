package priv

import (
	"context"
	"errors"
	"strings"
	"testing"

	"jailops.net/jailops/internal/sys/run"
	"jailops.net/jailops/sdk/api"
)

type holderRunner struct{ fstat, mount, jls string }

func (h holderRunner) Run(_ context.Context, c run.Cmd) (run.Result, error) {
	switch c.Name {
	case "/usr/bin/fstat":
		return run.Result{Stdout: []byte(h.fstat)}, nil
	case "/sbin/mount":
		return run.Result{Stdout: []byte(h.mount)}, nil
	case "/usr/sbin/jls":
		return run.Result{Stdout: []byte(h.jls)}, nil
	}
	return run.Result{}, errors.New("unexpected " + c.Name)
}

// A destroy that stays busy says what holds the mount point: the processes of fstat and the mounts below it.
func TestBusyDestroyNamesTheHolders(t *testing.T) {
	busy := api.Errorf(api.CodeBusy, "cannot unmount '/pool/projects/p/jails/web/root': pool or dataset is busy")
	r := holderRunner{
		fstat: "USER CMD PID FD MOUNT INUM MODE SZ|DV R/W\nroot pkg 4242 wd /pool/projects/p/jails/web/root 2 drwxr-xr-x 5 r\n",
		mount: "devfs on /pool/projects/p/jails/web/root/dev (devfs)\ntank on /other (zfs)\n",
	}
	err := withHolders(context.Background(), r, busy)
	if !api.IsCode(err, api.CodeBusy) {
		t.Fatalf("the code changed: %v", err)
	}
	msg := err.Error()
	for _, want := range []string{"pool or dataset is busy", "held by:", "pkg 4242", "mount: devfs on /pool/projects/p/jails/web/root/dev"} {
		if !strings.Contains(msg, want) {
			t.Errorf("%q is missing from %q", want, msg)
		}
	}
	if strings.Contains(msg, "/other") {
		t.Errorf("a mount elsewhere is named: %q", msg)
	}
	// nothing holds it that fstat or mount can see: the error is as it was
	if got := withHolders(context.Background(), holderRunner{}, busy); got != busy {
		t.Errorf("an error without holders changed: %v", got)
	}
	// other errors, and no runner, pass through
	other := errors.New("cannot destroy: no such dataset")
	if got := withHolders(context.Background(), r, other); got != other {
		t.Errorf("a different error changed: %v", got)
	}
	if got := withHolders(context.Background(), nil, busy); got != busy {
		t.Errorf("without a runner the error changed: %v", got)
	}
}

// A busy unmount names its holders as a destroy does: with no process left on it (fstat shows its heading only), the
// holder is the removed jail the kernel still tears down. The heading of fstat is no holder.
func TestBusyUnmountNamesTheDyingJail(t *testing.T) {
	e := newEnv(t)
	ds := "tank/jailops/projects/demo/jails/web/root"
	e.managedDS(ds)
	mp := "/pool/projects/demo/jails/web/root"
	e.runner.Add(run.Rule{Name: "mount", Args: []string{"-p"}, Result: run.Result{}})
	e.runner.OnFail("zfs", []string{"unmount", ds}, 1, "cannot unmount '"+mp+"': pool or dataset is busy\n")
	e.runner.On("/usr/bin/fstat", []string{"-f", mp}, "USER     CMD          PID   FD MOUNT      INUM MODE         SZ|DV R/W\n")
	e.runner.On("/sbin/mount", nil, "tank on /other (zfs)\n")
	e.runner.On("/usr/sbin/jls", []string{"-d", "-n", "jid", "name", "path", "dying"},
		"jid=3 name=demo_db path=/pool/projects/demo/jails/db/root nodying\njid=7 name=demo_web path="+mp+" dying\n")
	err := e.local.Unmount(context.Background(), ds)
	if !api.IsCode(err, api.CodeBusy) {
		t.Fatalf("the code changed: %v", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "held by:") || !strings.Contains(msg, "jail demo_web (jid 7) is removed and still being torn down") {
		t.Errorf("the dying jail is not named: %q", msg)
	}
	for _, not := range []string{"USER", "demo_db", "/other", "busy: busy"} {
		if strings.Contains(msg, not) {
			t.Errorf("%q is named: %q", not, msg)
		}
	}
}
