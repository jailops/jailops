package priv

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"jailops.net/jailops/internal/sys/jailos"
	"jailops.net/jailops/internal/sys/run"
	"jailops.net/jailops/sdk/api"
)

// A handler that does not end with its request (a step stuck in the kernel) does not keep the request's slot: once
// the request ended and abandonAfter passed, the request is answered and the connection takes new requests.
func TestStuckHandlerGivesBackItsSlot(t *testing.T) {
	old := abandonAfter
	abandonAfter = 200 * time.Millisecond
	defer func() { abandonAfter = old }()
	e := newEnv(t)
	e.cfg.Limits.MaxInflight = 1
	stuck := make(chan struct{})
	defer close(stuck)
	e.jails.ExecFn = func(string, jailos.ExecOpts) (run.Result, error) {
		<-stuck // ignores its context
		return run.Result{}, nil
	}
	l, _ := NewLocal(e.cfg, Deps{ZFS: e.zfs, Jails: e.jails, PF: e.pf, Net: e.net, Runner: e.runner}, WithoutChown())
	e.local = l
	mustWrite(t, filepath.Join(e.cfg.ConfDir, "alpha_web.conf"), e.goodConf())
	e.jails.Create(context.Background(), filepath.Join(e.cfg.ConfDir, "alpha_web.conf"), "alpha_web")
	f := e.serve(t, selfPeers())
	c, err := Dial(f.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := c.Jails().Exec(ctx, "alpha_web", jailos.ExecOpts{Argv: []string{"sleep"}}); err == nil {
		t.Fatal("the stuck request succeeded")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := c.ZFS().Exists(context.Background(), "tank/jailops")
		if err == nil {
			break
		}
		if !api.IsCode(err, api.CodeBusy) || time.Now().After(deadline) {
			t.Fatalf("the slot of the stuck request is still taken: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
