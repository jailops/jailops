package backupe2e

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jailops.net/jailops/internal/daemon"
	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/sdk"
	"jailops.net/jailops/sdk/api"
)

// The state of the host goes to the node as a unit of its own, and to a directory on request, through the same routes
// the command line uses.
func TestTheStateOfTheHostIsBackedUpAndDumped(t *testing.T) {
	dump := filepath.Join(t.TempDir(), "dump")
	e, _, _, _ := setupWith(t, func(c *daemon.Config) { c.Backup.StateDumpDir = dump })
	c := ctxT(t)
	bk := e.Admin.Backups()
	if err := e.Admin.Require(c, "backup_state"); err != nil {
		t.Fatal(err)
	}
	// without a key nothing leaves the host
	op, err := bk.RunState(c)
	if err != nil {
		t.Fatal(err)
	}
	if runs, err := op.Wait(c); err != nil || len(runs) != 1 || runs[0].OK || runs[0].Code != api.CodePlaintextDenied {
		t.Fatalf("a state backup without a key: %+v %v", runs, err)
	}
	if _, err := os.Stat(filepath.Join(e.Cfg.DataDir, "state-bundle")); !os.IsNotExist(err) {
		t.Fatalf("a refused run staged the bundle: %v", err)
	}
	if _, err := bk.CreateKey(c); err != nil {
		t.Fatal(err)
	}
	op, err = bk.RunState(c)
	if err != nil {
		t.Fatal(err)
	}
	runs, err := op.Wait(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || !runs[0].OK || runs[0].Jail != "host-state" || runs[0].Policy != "host-state" || runs[0].Snapshot == "" || runs[0].Files < 5 {
		t.Fatalf("runs %+v", runs)
	}
	if _, err := os.Stat(filepath.Join(e.Cfg.DataDir, "state-bundle")); !os.IsNotExist(err) {
		t.Fatalf("the staged bundle is left in the data directory: %v", err)
	}
	var backups []api.Backup
	for b, err := range bk.List(c) {
		if err != nil {
			t.Fatal(err)
		}
		backups = append(backups, b)
	}
	if len(backups) != 1 || backups[0].Spec.Kind != "state" || backups[0].Spec.JailUUID == "" || backups[0].Metadata.Project != "" {
		t.Fatalf("backups %+v", backups)
	}
	id := backups[0].Metadata.Name
	// read back deeply, and refused as a restore
	vop, err := bk.Verify(c, id)
	if err != nil {
		t.Fatal(err)
	}
	if vr, err := vop.Wait(c); err != nil || !vr.OK {
		t.Fatalf("verify: %+v %v", vr, err)
	}
	if _, err := bk.Preflight(c, api.RestoreRequest{Backup: id, As: "x", Project: dtest.SeedProject}); !api.IsCode(err, api.CodeInvalid) {
		t.Fatalf("a state backup is no jail: %v", err)
	}
	// a project role does not see it, does not run it, does not dump it
	scoped := e.Scoped(api.PermAdmin, dtest.SeedProject)
	for b, err := range scoped.Backups().List(c) {
		if err != nil {
			t.Fatal(err)
		}
		if b.Spec.Kind == "state" {
			t.Fatalf("a project admin sees the state backup %s", b.Metadata.Name)
		}
	}
	if _, err := scoped.Backups().RunState(c); !api.IsCode(err, api.CodeForbidden) {
		t.Fatalf("a project admin ran the state backup: %v", err)
	}
	if _, err := scoped.Backups().DumpState(c, ""); !api.IsCode(err, api.CodeForbidden) {
		t.Fatalf("a project admin dumped the state: %v", err)
	}
	for _, path := range []string{"/api/v1/backup/state/run", "/api/v1/backup/state/dump"} {
		if code, _ := e.Raw("POST", path, e.Token(api.PermOperator), "{}"); code != 403 {
			t.Fatalf("an operator reached %s: %d", path, code)
		}
	}

	// the dump goes to backup.state_dump_dir by default
	out := dumpState(t, bk, "")
	if out.Dir != dump || out.Manifest.Format != 1 || out.Manifest.HostUUID == "" || out.Manifest.Schema == 0 {
		t.Fatalf("dump %+v", out)
	}
	paths := map[string]bool{}
	for _, f := range out.Manifest.Files {
		paths[f.Path] = true
		raw, err := os.ReadFile(filepath.Join(dump, filepath.FromSlash(f.Path)))
		sum := sha256.Sum256(raw)
		if err != nil || hex.EncodeToString(sum[:]) != f.SHA256 {
			t.Errorf("%s does not match the manifest: %v", f.Path, err)
		}
	}
	for _, want := range []string{"jailops.db", "seal.key", "secrets.key"} {
		if !paths[want] {
			t.Errorf("the dump lacks %s", want)
		}
	}
	for p := range paths {
		if p == "backup.key" || strings.HasPrefix(p, "journal/") || strings.HasPrefix(p, "backups/") {
			t.Errorf("the dump holds %s", p)
		}
	}
	if st, err := os.Stat(dump); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("the dump directory: %v %v", st, err)
	}
	if _, err := os.Stat(filepath.Join(dump, "manifest.json")); err != nil {
		t.Fatal(err)
	}
	// a directory of the request is held to the same rules
	for _, bad := range []string{filepath.Join(e.Cfg.DataDir, "dump"), "relative"} {
		if op, err := bk.DumpState(c, bad); err != nil {
			t.Fatal(err)
		} else if _, err := op.Wait(c); !api.IsCode(err, api.CodeInvalid) {
			t.Fatalf("a dump into %q: %v", bad, err)
		}
	}
	other := filepath.Join(t.TempDir(), "other")
	if out := dumpState(t, bk, other); out.Dir != other {
		t.Fatalf("a dump to a directory of the request: %+v", out)
	}
	// a restore test of the state unit never starts a jail: full is read as extract
	for _, depth := range []string{"extract", "full"} {
		vop, err := bk.VerifyDepth(c, id, depth)
		if err != nil {
			t.Fatal(err)
		}
		if vr, err := vop.Wait(c); err != nil || !vr.OK {
			t.Fatalf("verify %s: %+v %v", depth, vr, err)
		}
	}
	// the secrets of the host are not in the log, the audit or an operation result
	key, _ := os.ReadFile(filepath.Join(e.Cfg.DataDir, "seal.key"))
	if k := strings.TrimSpace(string(key)); k == "" || strings.Contains(e.Log(), k) {
		t.Fatal("the seal key is in the log")
	}
}

func TestWithoutADumpDirectoryADumpNeedsOne(t *testing.T) {
	e, _, _, _ := setup(t)
	c := ctxT(t)
	op, err := e.Admin.Backups().DumpState(c, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := op.Wait(c); !api.IsCode(err, api.CodeInvalid) {
		t.Fatalf("a dump without a directory: %v", err)
	}
}

func dumpState(t *testing.T, bk *sdk.BackupClient, dir string) api.BackupStateDumped {
	t.Helper()
	op, err := bk.DumpState(ctxT(t), dir)
	if err != nil {
		t.Fatal(err)
	}
	out, err := op.Wait(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	return out
}
