package server_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"jailops.net/jailops/internal/daemon"
	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/server"
	"jailops.net/jailops/internal/sys/zfs"
	"jailops.net/jailops/sdk/api"
)

// bigSend makes every zfs send long (64 MiB after the stream of the fake), longer than what the buffers of a connection
// hold: a client that stops reading stalls the export.
type bigSend struct{ zfs.Client }

var padding = make([]byte, 64<<20)

func (z bigSend) Send(ctx context.Context, o zfs.SendOpts, w io.Writer) error {
	if err := z.Client.Send(ctx, o, w); err != nil {
		return err
	}
	_, err := io.Copy(w, bytes.NewReader(padding))
	return err
}

func boundEnv(t *testing.T, mutate func(*daemon.Config)) *dtest.Env {
	t.Helper()
	e := dtest.New(t, dtest.Options{Mutate: mutate, Clients: func(c *daemon.Clients) { c.ZFS = bigSend{c.ZFS} }})
	e.Seed()
	op, err := e.Admin.Jails().Create(context.Background(), dtest.WebJail("web"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := op.Wait(context.Background()); err != nil {
		t.Fatalf("%v\n%s", err, e.Log())
	}
	return e
}

// startExport begins an export of web and returns its reply, of which nothing is read yet.
func startExport(t *testing.T, e *dtest.Env) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("GET", e.HTTP.URL+"/api/v1/jails/web/export?project="+dtest.SeedProject, nil)
	req.Header.Set("Authorization", "Bearer "+e.Token(api.PermAdmin))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("export: %d %s", resp.StatusCode, b)
	}
	return resp
}

// waitFree waits until the jail web can be started (its lock is free) and no export snapshot is left.
func waitFree(t *testing.T, e *dtest.Env, within time.Duration, what string) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		op, err := e.Admin.Jails().Start(context.Background(), "web")
		if err == nil {
			if _, err = op.Wait(context.Background()); err == nil {
				break
			}
		}
		if !strings.Contains(err.Error(), "busy") || time.Now().After(deadline) {
			t.Fatalf("%s: the jail is still held: %v", what, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	snaps, err := e.ZFS.List(context.Background(), zfs.ListOpts{Types: []string{"snapshot"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range snaps {
		if strings.Contains(s.Name, "@jo-export-") {
			t.Errorf("%s: the export snapshot %s was left", what, s.Name)
		}
	}
}

// A client that stops reading an export (a reader of the pipe that stalls, a remote disk that blocks) no longer holds
// the jail: after the idle time without progress the export fails, its snapshots go, and the jail can be started,
// stopped, upgraded and deleted again.
func TestStalledExportReleasesTheJail(t *testing.T) {
	defer server.SetExportIdle(500 * time.Millisecond)()
	e := boundEnv(t, nil)
	resp := startExport(t, e)
	if _, err := io.ReadFull(resp.Body, make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	// the client reads nothing more
	waitFree(t, e, 10*time.Second, "a stalled export")
}

// An export that goes on, slowly, still ends at limits.export_max.
func TestSlowExportEndsAtItsLimit(t *testing.T) {
	e := boundEnv(t, func(c *daemon.Config) { c.Limits.ExportMax = daemon.Duration(time.Second) })
	resp := startExport(t, e)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		b := make([]byte, 4096)
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
			if _, err := resp.Body.Read(b); err != nil {
				return
			}
		}
	}()
	waitFree(t, e, 10*time.Second, "an export past its limit")
}
