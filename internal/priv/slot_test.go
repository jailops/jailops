package priv

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"jailops.net/jailops/internal/sys/jailos"
	"jailops.net/jailops/internal/sys/run"
	"jailops.net/jailops/sdk/api"
)

// stuckEnv serves a Local whose jail exec ignores its context until release is closed (a step stuck in the kernel).
func stuckEnv(t *testing.T, maxInflight int, opts ServerOptions) (c *Client, audit *syncBuf, release func()) {
	t.Helper()
	e := newEnv(t)
	e.cfg.Limits.MaxInflight = maxInflight
	stuck := make(chan struct{})
	e.jails.ExecFn = func(string, jailos.ExecOpts) (run.Result, error) {
		<-stuck
		return run.Result{}, nil
	}
	l, _ := NewLocal(e.cfg, Deps{ZFS: e.zfs, Jails: e.jails, PF: e.pf, Net: e.net, Runner: e.runner}, WithoutChown())
	mustWrite(t, filepath.Join(e.cfg.ConfDir, "alpha_web.conf"), e.goodConf())
	e.jails.Create(context.Background(), filepath.Join(e.cfg.ConfDir, "alpha_web.conf"), "alpha_web")
	audit = &syncBuf{}
	opts.Peers, opts.Audit = selfPeers(), NewAuditor(audit)
	srv := NewServer(l, opts)
	sock := sockPath(t)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	var once bool
	release = func() {
		if !once {
			once = true
			close(stuck)
		}
	}
	t.Cleanup(func() {
		release()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("shutdown: %v", err)
		}
		<-done
	})
	if c, err = Dial(sock); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, audit, release
}

func stuckExec(c *Client) error {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := c.Jails().Exec(ctx, "alpha_web", jailos.ExecOpts{Argv: []string{"sleep"}})
	return err
}

// waitUntil polls ok for up to 5 s.
func waitUntil(t *testing.T, what string, ok func() error) {
	t.Helper()
	end := time.Now().Add(5 * time.Second)
	for {
		err := ok()
		if err == nil {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%s: %v", what, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A handler that does not end with its request (a step stuck in the kernel) does not keep the request's slot: once
// the request ended and AbandonAfter passed, the request is answered and the connection takes new requests.
func TestStuckHandlerGivesBackItsSlot(t *testing.T) {
	c, audit, release := stuckEnv(t, 1, ServerOptions{AbandonAfter: 200 * time.Millisecond})
	if err := stuckExec(c); err == nil {
		t.Fatal("the stuck request succeeded")
	}
	waitUntil(t, "the slot of the stuck request is still taken", func() error {
		_, err := c.ZFS().Exists(context.Background(), "tank/jailops")
		return err
	})
	release()
	waitUntil(t, "the late return of the handler is not in the audit log", func() error {
		if !strings.Contains(audit.String(), "priv.request.returned") {
			return api.Errorf(api.CodeInternal, "not yet")
		}
		return nil
	})
}

// Handlers that run on after their request was answered are bounded: at MaxAbandoned of them every new request is
// refused until one of them ends.
func TestAbandonedHandlersAreBounded(t *testing.T) {
	c, _, release := stuckEnv(t, 4, ServerOptions{AbandonAfter: 100 * time.Millisecond, MaxAbandoned: 2})
	for i := 0; i < 2; i++ {
		if err := stuckExec(c); err == nil {
			t.Fatal("a stuck request succeeded")
		}
	}
	waitUntil(t, "a request is still taken with two handlers abandoned", func() error {
		_, err := c.ZFS().Exists(context.Background(), "tank/jailops")
		if api.IsCode(err, api.CodeBusy) && strings.Contains(err.Error(), "outlived") {
			return nil
		}
		return api.Errorf(api.CodeInternal, "want busy, got %v", err)
	})
	release()
	waitUntil(t, "requests are still refused after the handlers ended", func() error {
		_, err := c.ZFS().Exists(context.Background(), "tank/jailops")
		return err
	})
}
