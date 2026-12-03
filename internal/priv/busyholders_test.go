package priv

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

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
	err := withHolders(context.Background(), r, nil, busy)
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
	if got := withHolders(context.Background(), holderRunner{}, nil, busy); got != busy {
		t.Errorf("an error without holders changed: %v", got)
	}
	// other errors, and no runner, pass through
	other := errors.New("cannot destroy: no such dataset")
	if got := withHolders(context.Background(), r, nil, other); got != other {
		t.Errorf("a different error changed: %v", got)
	}
	if got := withHolders(context.Background(), nil, nil, busy); got != busy {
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

// countRunner answers as holderRunner and counts the runs of fstat; with block, fstat runs until its context ends.
type countRunner struct {
	holderRunner
	fstats *int
	block  bool
}

func (c countRunner) Run(ctx context.Context, cmd run.Cmd) (run.Result, error) {
	if cmd.Name == "/usr/bin/fstat" {
		*c.fstats++
		if c.block {
			<-ctx.Done()
			return run.Result{}, ctx.Err()
		}
	}
	return c.holderRunner.Run(ctx, cmd)
}

// The refusals of a series of tries (every half second, a stop or a destroy) look for the holders once, and each of them
// names them; a refusal after a pause, or of another mount point, looks again.
func TestTheHoldersAreLookedForOnceInASeries(t *testing.T) {
	series := holderSeries
	t.Cleanup(func() { holderSeries = series })
	holderSeries = 200 * time.Millisecond
	busy := func(mp string) error {
		return api.Errorf(api.CodeBusy, "cannot unmount '%s': pool or dataset is busy", mp)
	}
	n := 0
	r := countRunner{holderRunner: holderRunner{fstat: "root sh 52 wd /pool/a 2 drwxr-xr-x 5 r\n"}, fstats: &n}
	var memo holderMemo
	for i := 0; i < 3; i++ {
		if err := withHolders(context.Background(), r, &memo, busy("/pool/a")); !strings.Contains(err.Error(), "held by:\n  root sh 52") {
			t.Fatalf("refusal %d does not name the holder: %v", i, err)
		}
	}
	if n != 1 {
		t.Errorf("fstat ran %d times in one series", n)
	}
	withHolders(context.Background(), r, &memo, busy("/pool/b"))
	if n != 2 {
		t.Errorf("another mount point: fstat ran %d times", n)
	}
	time.Sleep(300 * time.Millisecond)
	withHolders(context.Background(), r, &memo, busy("/pool/a"))
	if n != 3 {
		t.Errorf("after a pause: fstat ran %d times", n)
	}
}

// Looking for the holders ends in time for the busy answer to reach the caller before its deadline, and a look cut
// short is not remembered.
func TestLookingForTheHoldersLeavesTimeForTheAnswer(t *testing.T) {
	busy := api.Errorf(api.CodeBusy, "cannot unmount '/pool/a': pool or dataset is busy")
	n := 0
	r := countRunner{fstats: &n, block: true}
	var memo holderMemo
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	err := withHolders(ctx, r, &memo, busy)
	if d := time.Since(t0); d > 300*time.Millisecond || ctx.Err() != nil {
		t.Errorf("the look took %s", d)
	}
	if !api.IsCode(err, api.CodeBusy) {
		t.Errorf("the answer is %v, not busy", err)
	}
	if _, ok := memo.recall("/pool/a"); ok {
		t.Error("a look cut short is remembered")
	}
}
