package server_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"jailops.net/jailops/internal/daemon"
	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/server"
	"jailops.net/jailops/internal/sys/zfs"
	"jailops.net/jailops/sdk/api"
)

// bigSend makes every zfs send long (64 MiB after the stream of the fake), longer than what the buffers of a connection
// hold: a client that stops reading stalls the export.
type bigSend struct {
	zfs.Client
	pause time.Duration // before the first byte, as a zfs send that reads for a while before it writes
}

var padding = make([]byte, 64<<20)

func (z bigSend) Send(ctx context.Context, o zfs.SendOpts, w io.Writer) error {
	time.Sleep(z.pause)
	if err := z.Client.Send(ctx, o, w); err != nil {
		return err
	}
	_, err := io.Copy(w, bytes.NewReader(padding))
	return err
}

func boundEnv(t *testing.T, mutate func(*daemon.Config)) *dtest.Env {
	t.Helper()
	return boundEnvPause(t, mutate, 0)
}

func boundEnvPause(t *testing.T, mutate func(*daemon.Config), pause time.Duration) *dtest.Env {
	t.Helper()
	return boundEnvOpts(t, dtest.Options{Mutate: mutate}, pause)
}

func boundEnvOpts(t *testing.T, o dtest.Options, pause time.Duration) *dtest.Env {
	t.Helper()
	o.Clients = func(c *daemon.Clients) { c.ZFS = bigSend{Client: c.ZFS, pause: pause} }
	e := dtest.New(t, o)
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
	return startExportWith(t, e, http.DefaultClient, e.HTTP.URL)
}

func startExportWith(t *testing.T, e *dtest.Env, c *http.Client, base string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("GET", base+"/api/v1/jails/web/export?project="+dtest.SeedProject, nil)
	req.Header.Set("Authorization", "Bearer "+e.Token(api.PermAdmin))
	resp, err := c.Do(req)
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

// An export on a connection that is kept alive leaves no deadline behind: the next request on the same connection,
// after more than the idle time, is answered.
func TestExportLeavesNoDeadlineOnTheConnection(t *testing.T) {
	defer server.SetExportIdle(300 * time.Millisecond)()
	e := boundEnv(t, nil)
	tr := &http.Transport{MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr}
	resp := startExportWith(t, e, c, e.HTTP.URL)
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := resp.Trailer.Get("X-Jailops-Export"); got != "ok" {
		t.Fatalf("export trailer %q", got)
	}
	time.Sleep(time.Second)
	reused := false
	req, _ := http.NewRequest("GET", e.HTTP.URL+"/api/v1/jails?project="+dtest.SeedProject, nil)
	req.Header.Set("Authorization", "Bearer "+e.Token(api.PermAdmin))
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }}))
	r2, err := c.Do(req)
	if err != nil {
		t.Fatalf("a request on the connection of the export: %v", err)
	}
	b, err := io.ReadAll(r2.Body)
	r2.Body.Close()
	if err != nil || r2.StatusCode != http.StatusOK {
		t.Fatalf("a request on the connection of the export: %d %v %.200s", r2.StatusCode, err, b)
	}
	if !reused {
		t.Fatal("the second request did not use the connection of the export")
	}
}

// h2Server serves the daemon over HTTP/2 with TLS, as the daemon's HTTPS listener does.
func h2Server(t *testing.T, e *dtest.Env) (*http.Client, string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(e.D.Handler())
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Client(), srv.URL
}

// An export whose first byte comes later than the idle time (zfs send reads before it writes) is not cut off, over
// HTTP/1.1 or HTTP/2: only a client that does not take what is written is.
func TestExportThatStartsSlowly(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTP/2 %v", h2), func(t *testing.T) { slowStart(t, h2) })
	}
}

func slowStart(t *testing.T, h2 bool) {
	defer server.SetExportIdle(300 * time.Millisecond)()
	e := boundEnvPause(t, nil, time.Second)
	c, base := http.DefaultClient, e.HTTP.URL
	if h2 {
		c, base = h2Server(t, e)
	}
	resp := startExportWith(t, e, c, base)
	if h2 && resp.ProtoMajor != 2 {
		t.Fatalf("protocol %s", resp.Proto)
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("the export was cut off: %v", err)
	}
	resp.Body.Close()
	if got := resp.Trailer.Get("X-Jailops-Export"); got != "ok" {
		t.Fatalf("export trailer %q", got)
	}
}

// Over HTTP/2 too, a client that stops taking the file frees the jail.
func TestStalledExportOverHTTP2(t *testing.T) {
	defer server.SetExportIdle(500 * time.Millisecond)()
	e := boundEnv(t, nil)
	c, base := h2Server(t, e)
	resp := startExportWith(t, e, c, base)
	if _, err := io.ReadFull(resp.Body, make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	waitFree(t, e, 10*time.Second, "a stalled export over HTTP/2")
}

// A client over HTTP/2 that takes nothing at all any more blocks the writes of the whole connection, where no deadline
// of the stream reaches: curl does so when the reader of its output stalls, with a large window of its own, so its
// socket is full and the server's frame writer waits on it. The connection is closed once it took no byte for the idle
// time of writes, and the jail is free.
func TestExportWhoseConnectionStallsOverHTTP2(t *testing.T) {
	defer server.SetExportIdle(500 * time.Millisecond)()
	e := boundEnvOpts(t, dtest.Options{Listen: true, WriteByteTimeout: time.Second}, 0)
	conn, err := tls.Dial("tcp", e.D.HTTPSAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if p := conn.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Fatalf("protocol %q", p)
	}
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(conn, conn)
	if err := fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1<<31 - 1}); err != nil {
		t.Fatal(err)
	}
	if err := fr.WriteWindowUpdate(0, 1<<31-1-65535); err != nil {
		t.Fatal(err)
	}
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	for _, f := range [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", e.D.HTTPSAddr()},
		{":path", "/api/v1/jails/web/export?project=" + dtest.SeedProject}, {"authorization", "Bearer " + e.Token(api.PermAdmin)}} {
		_ = enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: hb.Bytes(), EndStream: true, EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	// the first DATA frame of the file, then nothing is read any more
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		if s, ok := f.(*http2.SettingsFrame); ok && !s.IsAck() {
			_ = fr.WriteSettingsAck()
		}
		if _, ok := f.(*http2.DataFrame); ok {
			break
		}
	}
	waitFree(t, e, 30*time.Second, "an export whose HTTP/2 connection stalled")
}
