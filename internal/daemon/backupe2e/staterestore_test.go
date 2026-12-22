package backupe2e

import (
	"crypto/tls"
	"path/filepath"
	"strings"
	"testing"

	"jailops.net/jailops/internal/daemon"
	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/sdk"
	"jailops.net/jailops/sdk/api"
)

// freshHostOn is a host that has just been installed and points at the node of addr: no objects but the default storage.
func freshHostOn(t *testing.T, addr string) *dtest.Env {
	t.Helper()
	return dtest.New(t, dtest.Options{
		BackupTLS:     &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}},
		BackupMounter: &dirMounter{root: t.TempDir(), live: map[string]string{}},
		Mutate: func(c *daemon.Config) {
			c.Backup = &daemon.BackupConf{
				KeyPath:         filepath.Join(c.DataDir, "backup.key"),
				Node:            daemon.BackupNode{Address: addr, Fingerprint: strings.Repeat("0", 64), CertFile: "/x/cert.pem", KeyFile: "/x/key.pem"},
				AllowUnescrowed: true,
			}
		}})
}

// The state of a host restores onto a fresh host, from the node and from a dump: the host comes back with its UUID, its
// users, its tokens and its objects, and its daemon starts on them.
func TestTheStateOfAHostRestoresOntoAFreshHost(t *testing.T) {
	dump := filepath.Join(t.TempDir(), "dump")
	a, _, _, addr := setupWith(t, func(c *daemon.Config) { c.Backup.StateDumpDir = dump })
	c := ctxT(t)
	bk := a.Admin.Backups()
	if _, err := a.Global().Users().Create(c, api.UserCreate{Metadata: api.ObjectMeta{Name: "carol"},
		Spec: api.UserSpec{Permission: api.PermOperator, Global: true}, Password: "a long enough password 1"}); err != nil {
		t.Fatal(err)
	}
	token, admin := a.Token(api.PermReadonly), a.Token(api.PermAdmin)
	made, err := bk.CreateKey(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bk.Targets().Create(c, api.BackupTarget{Metadata: api.ObjectMeta{Name: "vault"}, Spec: api.BackupTargetSpec{Kind: "node", Address: addr, Fingerprint: strings.Repeat("0", 64)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := bk.Policies().Create(c, api.BackupPolicy{Metadata: api.ObjectMeta{Name: "nightly"}, Spec: api.BackupPolicySpec{
		Selector: map[string]string{"backup": "yes"}, Targets: []string{"vault"}, Schedule: "0 2 * * *", Retention: api.RetentionPolicy{Last: 3}}}); err != nil {
		t.Fatal(err)
	}
	info, err := a.Admin.Info(c)
	if err != nil {
		t.Fatal(err)
	}
	op, err := bk.RunState(c)
	if err != nil {
		t.Fatal(err)
	}
	if runs, err := op.Wait(c); err != nil || len(runs) != 1 || !runs[0].OK {
		t.Fatalf("state backup: %+v %v", runs, err)
	}
	dumpState(t, bk, "")
	a.Stop() // the old host is gone

	// the tokens of the old host are the ones that work on the restored one: the fresh host's are gone with its database
	oldAdmin := func(t *testing.T, e *dtest.Env) *sdk.Client {
		t.Helper()
		cl, err := sdk.Connect(c, sdk.Remote(e.HTTP.URL, sdk.WithToken(admin), sdk.WithProject(dtest.SeedProject), sdk.WithRetries(0)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cl.Close() })
		return cl
	}
	check := func(t *testing.T, e *dtest.Env) {
		t.Helper()
		cl := oldAdmin(t, e)
		got, err := cl.Info(c)
		if err != nil {
			t.Fatal(err)
		}
		if got.HostUUID != info.HostUUID {
			t.Fatalf("the host is %s, not the restored %s", got.HostUUID, info.HostUUID)
		}
		if code, body := e.Raw("GET", "/api/v1/users", admin, ""); code != 200 || !strings.Contains(body, `"carol"`) {
			t.Fatalf("the token of the old host or its user: %d %s", code, body)
		}
		if code, body := e.Raw("GET", "/api/v1/networks", token, ""); code != 200 || !strings.Contains(body, `"lan"`) {
			t.Fatalf("a read-only token of the old host: %d %s", code, body)
		}
		if _, err := cl.Backups().Policies().Get(c, "nightly"); err != nil {
			t.Fatalf("the policy: %v", err)
		}
		if _, err := cl.Networks().Get(c, "lan"); err != nil {
			t.Fatalf("the network: %v", err)
		}
	}

	t.Run("from the node", func(t *testing.T) {
		b := freshHostOn(t, addr)
		// the existing way to the repository: the recovery key, while the daemon runs
		if _, err := b.Global().Backups().ImportKey(c, api.BackupKeyImport{RecoveryKey: made.RecoveryKey}); err != nil {
			t.Fatal(err)
		}
		b.Stop()
		opts := daemon.StateRestoreOptions{Config: b.Cfg, FromNode: true, Version: "test", NodeTLS: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}}}
		list, err := daemon.RestoreState(c, opts)
		if err != nil {
			t.Fatal(err)
		}
		if len(list.Backups) != 1 || list.Backups[0].Host != info.HostUUID || list.CurrentHost == "" || list.CurrentHost == info.HostUUID {
			t.Fatalf("listing %+v", list)
		}
		opts.Snapshot = list.Backups[0].Snapshot
		res, err := daemon.RestoreState(c, opts)
		if err != nil {
			t.Fatal(err)
		}
		if res.Manifest.HostUUID != info.HostUUID || len(res.Replaced) == 0 {
			t.Fatalf("restore %+v", res)
		}
		b.Start()
		check(t, b)
		// the key stayed, so the restored host backs its state up again, as the old host
		op, err := oldAdmin(t, b).Backups().RunState(c)
		if err != nil {
			t.Fatal(err)
		}
		if runs, err := op.Wait(c); err != nil || len(runs) != 1 || !runs[0].OK || runs[0].JailUUID != info.HostUUID {
			t.Fatalf("state backup of the restored host: %+v %v", runs, err)
		}
	})
	t.Run("from a dump", func(t *testing.T) {
		b := freshHostOn(t, addr)
		b.Stop()
		if _, err := daemon.RestoreState(c, daemon.StateRestoreOptions{Config: b.Cfg, Dir: dump, Version: "test"}); err != nil {
			t.Fatal(err)
		}
		b.Start()
		check(t, b)
	})
}
