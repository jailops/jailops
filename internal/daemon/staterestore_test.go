package daemon

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"jailops.net/jailops/internal/state"
	"jailops.net/jailops/internal/store"
	"jailops.net/jailops/sdk/api"
)

const (
	oldHostUUID   = "11111111-2222-4333-8444-555555555555" // the host of newBundleRig
	freshHostUUID = "99999999-8888-4777-8666-555555555555"
)

// bundleOf writes the bundle of the rig into a new directory, as a dump does.
func bundleOf(t *testing.T, r *bundleRig) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "bundle")
	if _, err := r.b.assemble(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

// freshHost makes the data and state directories of a host that jailops-setup has just made: its own database and
// keys, a certificate and the default storage. Its daemon is stopped.
func freshHost(t *testing.T) Config {
	t.Helper()
	root := t.TempDir()
	cfg := Config{DataDir: filepath.Join(root, "db"), StateDir: filepath.Join(root, "db", "state")}
	db, err := store.Open(filepath.Join(cfg.DataDir, "jailops.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Meta.Set(context.Background(), "host_uuid", freshHostUUID); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(cfg.DataDir, "seal.key"), "fresh-seal\n", 0o600)
	put(t, filepath.Join(cfg.DataDir, "secrets.key"), "fresh-secrets\n", 0o600)
	put(t, filepath.Join(cfg.DataDir, "tls", "server.crt"), "fresh-cert", 0o644)
	put(t, filepath.Join(cfg.DataDir, "backup.key"), "THE-HOST-KEY", 0o600)
	storage := "../store/testdata/upgrade/v0.9.6/state/objects/Storage/00000000-0000-4000-8000-000000000001.json"
	put(t, filepath.Join(cfg.StateDir, "objects", "Storage", "00000000-0000-4000-8000-000000000001.json"), readFile(t, storage), 0o600)
	put(t, filepath.Join(cfg.StateDir, "backup-catalog.json"), "{}", 0o600)
	return cfg
}

// digest is every entry below dir with its mode and content hash: "nothing changed" compares two of them.
func digest(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		info, err := d.Info()
		if err != nil {
			return err
		}
		v := info.Mode().String()
		if d.Type().IsRegular() {
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(raw)
			v += " " + hex.EncodeToString(sum[:])
		}
		out[rel] = v
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sameTree(t *testing.T, before, after map[string]string) {
	t.Helper()
	for k, v := range before {
		if after[k] != v {
			t.Errorf("%s changed: %q -> %q", k, v, after[k])
		}
	}
	for k := range after {
		if _, ok := before[k]; !ok && k != filepath.Join("state", ".lock") {
			t.Errorf("%s appeared", k)
		}
	}
}

func restoreOpts(cfg Config, dir string) StateRestoreOptions {
	return StateRestoreOptions{Config: cfg, Dir: dir, Version: "9.9.9",
		Now: func() time.Time { return time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC) }}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestRestorePutsTheBundleBackAndKeepsWhatItReplaced(t *testing.T) {
	r := newBundleRig(t)
	bundle := bundleOf(t, r)
	cfg := freshHost(t)
	// leftovers of the fresh database that must not stay next to the restored one
	put(t, filepath.Join(cfg.DataDir, "jailops.db-wal"), "fresh wal", 0o600)
	put(t, filepath.Join(cfg.DataDir, "jailops.db.before-schema-3"), "fresh copy", 0o600)
	res, err := RestoreState(context.Background(), restoreOpts(cfg, bundle))
	if err != nil {
		t.Fatal(err)
	}
	if res.CurrentHost != freshHostUUID || res.Manifest.HostUUID != oldHostUUID {
		t.Fatalf("result %+v", res)
	}
	// every file of the bundle is in its place, byte for byte
	for _, f := range res.Manifest.Files {
		var dst string
		switch {
		case strings.HasPrefix(f.Path, "state/"):
			dst = filepath.Join(cfg.StateDir, strings.TrimPrefix(f.Path, "state/"))
		case f.Path == "jailopsd.yaml" || strings.HasPrefix(f.Path, "host/"):
			dst = filepath.Join(res.Reference, f.Path)
		default:
			dst = filepath.Join(cfg.DataDir, f.Path)
		}
		if readFile(t, dst) != readFile(t, filepath.Join(bundle, f.Path)) {
			t.Errorf("%s is not the bundle's", f.Path)
		}
	}
	// the database is the old host's, without its sessions, and opens
	db, err := store.Open(filepath.Join(cfg.DataDir, "jailops.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := db.Meta.Get(context.Background(), "host_uuid"); id != oldHostUUID {
		t.Fatalf("host uuid %q", id)
	}
	if u, err := db.Users.GetByName(context.Background(), "alice"); err != nil || u.ID != "u1" {
		t.Fatalf("user: %+v %v", u, err)
	}
	db.Close()
	// what the fresh host had is kept, and what is not the bundle's stays where it was
	repl := filepath.Join(cfg.DataDir, "replaced-20261201T100000Z")
	if res.Replaced[0] != repl || res.Replaced[1] != filepath.Join(cfg.StateDir, "replaced-20261201T100000Z") {
		t.Fatalf("replaced %v", res.Replaced)
	}
	for _, f := range []string{"seal.key", "secrets.key", "jailops.db", "jailops.db-wal", "jailops.db.before-schema-3", "tls/server.crt"} {
		if _, err := os.Stat(filepath.Join(repl, f)); err != nil {
			t.Errorf("the replaced %s is not kept: %v", f, err)
		}
	}
	if _, err := os.Stat(filepath.Join(res.Replaced[1], "objects", "Storage", "00000000-0000-4000-8000-000000000001.json")); err != nil {
		t.Errorf("the replaced objects are not kept: %v", err)
	}
	for _, gone := range []string{"jailops.db-wal", "jailops.db.before-schema-3"} {
		if _, err := os.Stat(filepath.Join(cfg.DataDir, gone)); !os.IsNotExist(err) {
			t.Errorf("%s of the fresh database is still next to the restored one: %v", gone, err)
		}
	}
	if readFile(t, filepath.Join(cfg.DataDir, "backup.key")) != "THE-HOST-KEY" || readFile(t, filepath.Join(cfg.StateDir, "backup-catalog.json")) != "{}" {
		t.Error("the restore touched what is not in the bundle")
	}
	// no stage is left, and the modes are the daemon's
	ents, _ := os.ReadDir(cfg.DataDir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".state-") {
			t.Errorf("left behind: %s", e.Name())
		}
	}
	for _, p := range []string{"jailops.db", "seal.key", "secrets.key", "tls/server.key", "tls/acme/account.key", "state/objects/Network/lan.json"} {
		if st, err := os.Stat(filepath.Join(cfg.DataDir, p)); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", p, st, err)
		}
	}
	for _, p := range []string{"tls", "tls/acme", "state/objects", "state/objects/Network"} {
		if st, err := os.Stat(filepath.Join(cfg.DataDir, p)); err != nil || st.Mode().Perm() != 0o750 {
			t.Errorf("%s: %v %v", p, st, err)
		}
	}
}

func TestRestoreRefusesABundleThatDoesNotMatchItsManifest(t *testing.T) {
	type tamper func(t *testing.T, dir string, m *api.StateManifest)
	cases := map[string]tamper{
		"a changed byte": func(t *testing.T, dir string, m *api.StateManifest) {
			put(t, filepath.Join(dir, "state", "objects", "Network", "lan.json"), "{ }", 0o600)
		},
		"a longer file": func(t *testing.T, dir string, m *api.StateManifest) {
			put(t, filepath.Join(dir, "seal.key"), "seal-key\nmore", 0o600)
		},
		"a missing file": func(t *testing.T, dir string, m *api.StateManifest) {
			os.Remove(filepath.Join(dir, "tls", "server.key"))
		},
		// the links point at files of the right size and sha256: the link itself is refused
		"a link to the same file in the bundle": func(t *testing.T, dir string, m *api.StateManifest) {
			linkTo(t, filepath.Join(dir, "secrets.key"), ".secrets.key")
		},
		"a link to the same directory in the bundle": func(t *testing.T, dir string, m *api.StateManifest) {
			linkTo(t, filepath.Join(dir, "tls"), ".tls")
		},
		"a link to the same file outside the bundle": func(t *testing.T, dir string, m *api.StateManifest) {
			linkTo(t, filepath.Join(dir, "secrets.key"), filepath.Join(t.TempDir(), "secrets.key"))
		},
		"a linked directory": func(t *testing.T, dir string, m *api.StateManifest) {
			linkTo(t, filepath.Join(dir, "tls"), filepath.Join(t.TempDir(), "tls"))
		},
		"no schema": func(t *testing.T, dir string, m *api.StateManifest) {
			setUserVersion(t, filepath.Join(dir, "jailops.db"), 0)
			raw, err := os.ReadFile(filepath.Join(dir, "jailops.db"))
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(raw)
			for i, f := range m.Files {
				if f.Path == "jailops.db" {
					m.Files[i].Size, m.Files[i].SHA256 = int64(len(raw)), hex.EncodeToString(sum[:])
				}
			}
			m.Schema = 0
		},
		"a path out of the bundle": func(t *testing.T, dir string, m *api.StateManifest) {
			m.Files = append(m.Files, api.StateFile{Path: "../escape", Size: 1, SHA256: strings.Repeat("0", 64)})
		},
		"a file the bundle never has": func(t *testing.T, dir string, m *api.StateManifest) {
			m.Files = append(m.Files, api.StateFile{Path: "backup.key", Size: 1, SHA256: strings.Repeat("0", 64)})
		},
		"a record of state_dir the bundle never has": func(t *testing.T, dir string, m *api.StateManifest) {
			m.Files = append(m.Files, api.StateFile{Path: "state/boot-id", Size: 1, SHA256: strings.Repeat("0", 64)})
		},
		"no database": func(t *testing.T, dir string, m *api.StateManifest) {
			for i, f := range m.Files {
				if f.Path == "jailops.db" {
					m.Files = append(m.Files[:i], m.Files[i+1:]...)
					break
				}
			}
		},
		"no hash": func(t *testing.T, dir string, m *api.StateManifest) { m.Files[0].SHA256 = "" },
		"no manifest": func(t *testing.T, dir string, m *api.StateManifest) {
			m.Format = -1 // marks: remove it
		},
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			r := newBundleRig(t)
			bundle := bundleOf(t, r)
			var m api.StateManifest
			if err := json.Unmarshal([]byte(readFile(t, filepath.Join(bundle, stateManifestName))), &m); err != nil {
				t.Fatal(err)
			}
			fn(t, bundle, &m)
			if m.Format == -1 {
				os.Remove(filepath.Join(bundle, stateManifestName))
			} else {
				raw, _ := json.Marshal(m)
				put(t, filepath.Join(bundle, stateManifestName), string(raw), 0o600)
			}
			cfg := freshHost(t)
			before := digest(t, cfg.DataDir)
			_, err := RestoreState(context.Background(), restoreOpts(cfg, bundle))
			if !api.IsCode(err, api.CodeInvalid) {
				t.Fatalf("restored: %v", err)
			}
			sameTree(t, before, digest(t, cfg.DataDir))
		})
	}
}

func TestRestoreRefusesWhileTheDaemonRuns(t *testing.T) {
	r := newBundleRig(t)
	bundle := bundleOf(t, r)
	cfg := freshHost(t)
	s, err := state.Open(cfg.StateDir, state.Options{}) // what a running daemon holds
	if err != nil {
		t.Fatal(err)
	}
	before := digest(t, cfg.DataDir)
	_, err = RestoreState(context.Background(), restoreOpts(cfg, bundle))
	if !api.IsCode(err, api.CodeBusy) || !strings.Contains(err.Error(), "service jailopsd stop") {
		t.Fatalf("restored under a running daemon: %v", err)
	}
	sameTree(t, before, digest(t, cfg.DataDir))
	s.Close()
	if _, err := RestoreState(context.Background(), restoreOpts(cfg, bundle)); err != nil {
		t.Fatalf("after the stop: %v", err)
	}
	// and a daemon that starts after the restore gets the lock
	f, err := os.OpenFile(filepath.Join(cfg.StateDir, ".lock"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("the restore kept the lock: %v", err)
	}
}

func TestRestoreRefusesAHostInUseUnlessTold(t *testing.T) {
	r := newBundleRig(t)
	bundle := bundleOf(t, r)
	cfg := freshHost(t)
	put(t, filepath.Join(cfg.StateDir, "objects", "Network", "n1.json"), "{}", 0o600)
	put(t, filepath.Join(cfg.StateDir, "objects", "Project", "p1.json"), "{}", 0o600)
	before := digest(t, cfg.DataDir)
	_, err := RestoreState(context.Background(), restoreOpts(cfg, bundle))
	if !api.IsCode(err, api.CodePreconditionFailed) || !strings.Contains(err.Error(), "1 Network") || !strings.Contains(err.Error(), "-replace") || strings.Contains(err.Error(), "--replace") {
		t.Fatalf("restored over a host in use: %v", err)
	}
	sameTree(t, before, digest(t, cfg.DataDir))
	o := restoreOpts(cfg, bundle)
	o.Replace = true
	res, err := RestoreState(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(res.Replaced[1], "objects", "Network", "n1.json")); err != nil {
		t.Fatalf("the replaced objects are not kept: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cfg.StateDir, "objects", "Network", "n1.json")); !os.IsNotExist(err) {
		t.Fatalf("an object of the replaced state is still there: %v", err)
	}
}

// rewriteManifest changes the manifest of a bundle and the hash of a file it rewrote.
func rewriteManifest(t *testing.T, dir string, fn func(m *api.StateManifest)) {
	t.Helper()
	var m api.StateManifest
	if raw, err := os.ReadFile(filepath.Join(dir, stateManifestName)); err == nil {
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
	}
	fn(&m)
	for i, f := range m.Files {
		raw, err := os.ReadFile(filepath.Join(dir, f.Path))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		m.Files[i].Size, m.Files[i].SHA256 = int64(len(raw)), hex.EncodeToString(sum[:])
	}
	raw, _ := json.Marshal(m)
	put(t, filepath.Join(dir, stateManifestName), string(raw), 0o600)
}

func setUserVersion(t *testing.T, path string, v int) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", v)); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreRefusesABundleNewerThanTheBinary(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string){
		"a newer release": func(t *testing.T, dir string) {
			rewriteManifest(t, dir, func(m *api.StateManifest) { m.Release = "10.0.0" })
		},
		"a newer format": func(t *testing.T, dir string) {
			rewriteManifest(t, dir, func(m *api.StateManifest) { m.Format = stateBundleFormat + 1 })
		},
		"a newer schema": func(t *testing.T, dir string) {
			setUserVersion(t, filepath.Join(dir, "jailops.db"), store.SchemaVersion()+1)
			rewriteManifest(t, dir, func(m *api.StateManifest) { m.Schema = store.SchemaVersion() + 1 })
		},
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			bundle := bundleOf(t, newBundleRig(t))
			fn(t, bundle)
			cfg := freshHost(t)
			before := digest(t, cfg.DataDir)
			_, err := RestoreState(context.Background(), restoreOpts(cfg, bundle))
			if !api.IsCode(err, api.CodeVersionSkew) {
				t.Fatalf("restored: %v", err)
			}
			sameTree(t, before, digest(t, cfg.DataDir))
		})
	}
	// a database whose schema is not the one its manifest names is refused too
	bundle := bundleOf(t, newBundleRig(t))
	setUserVersion(t, filepath.Join(bundle, "jailops.db"), store.SchemaVersion()-1)
	rewriteManifest(t, bundle, func(*api.StateManifest) {})
	if _, err := RestoreState(context.Background(), restoreOpts(freshHost(t), bundle)); !api.IsCode(err, api.CodeInvalid) {
		t.Fatalf("a database of another schema than the manifest's: %v", err)
	}
}

// A bundle of an older release restores into this one: the restore leaves the database and the objects as they are, and
// the next start migrates them forward, as for an upgrade in place. The objects are those of the 0.8.0 fixture and the
// database has an older schema than this binary.
func TestRestoreOfAnOlderReleaseMigratesForwardAtTheNextStart(t *testing.T) {
	fixture := "../store/testdata/upgrade/v0.8.0"
	bundle := filepath.Join(t.TempDir(), "bundle")
	copyDir(t, filepath.Join(fixture, "state", "objects"), filepath.Join(bundle, "state", "objects"))
	old := store.SchemaVersion() - 1
	db, err := sql.Open("sqlite", "file:"+filepath.Join(bundle, "jailops.db"))
	if err != nil {
		t.Fatal(err)
	}
	for v := 1; v <= old; v++ {
		matches, _ := filepath.Glob(fmt.Sprintf("../store/migrations/%04d_*.sql", v))
		if len(matches) != 1 {
			t.Fatalf("migration %d: %v", v, matches)
		}
		if _, err := db.Exec(readFile(t, matches[0])); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", old)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO meta (key, value) VALUES ('host_uuid', ?)", oldHostUUID); err != nil {
		t.Fatal(err)
	}
	db.Close()
	put(t, filepath.Join(bundle, "seal.key"), "old-seal\n", 0o600)
	put(t, filepath.Join(bundle, "secrets.key"), "old-secrets\n", 0o600)
	rewriteManifest(t, bundle, func(m *api.StateManifest) {
		m.Format, m.Release, m.Schema, m.HostUUID = stateBundleFormat, "0.8.0", old, oldHostUUID
		_ = filepath.WalkDir(bundle, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() && d.Name() != stateManifestName {
				rel, _ := filepath.Rel(bundle, p)
				m.Files = append(m.Files, api.StateFile{Path: filepath.ToSlash(rel)})
			}
			return nil
		})
	})
	cfg := freshHost(t)
	if _, err := RestoreState(context.Background(), restoreOpts(cfg, bundle)); err != nil {
		t.Fatal(err)
	}
	// the restore did not migrate
	if v, _, err := store.OpenReadOnlyCheck(context.Background(), filepath.Join(cfg.DataDir, "jailops.db")); err != nil || v != old {
		t.Fatalf("schema after the restore %d %v", v, err)
	}
	// the next start does, with the copy of the old schema first
	s, err := store.Open(filepath.Join(cfg.DataDir, "jailops.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := s.Version(context.Background()); v != store.SchemaVersion() {
		t.Fatalf("schema after the start %d", v)
	}
	if id, _ := s.Meta.Get(context.Background(), "host_uuid"); id != oldHostUUID {
		t.Fatalf("host uuid %q", id)
	}
	s.Close()
	if _, err := os.Stat(filepath.Join(cfg.DataDir, fmt.Sprintf("jailops.db.before-schema-%d", store.SchemaVersion()))); err != nil {
		t.Fatalf("no copy before the migration: %v", err)
	}
	st, err := state.Open(cfg.StateDir, state.Options{})
	if err != nil {
		t.Fatalf("the objects of 0.8.0 do not load: %v", err)
	}
	defer st.Close()
	if fw := st.TakeMigratedForwards(); len(fw) != 1 {
		t.Fatalf("the objects of 0.8.0 were not migrated: forwards %+v", fw)
	}
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o700)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), raw, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// As root the files get the owner of the directory they are put in, the lock file a restore makes too, so that the
// daemon, which runs as its own user, can open them.
func TestRestoreAsRootGivesTheFilesToTheDaemonsUser(t *testing.T) {
	bundle := bundleOf(t, newBundleRig(t))
	cfg := freshHost(t)
	os.Remove(filepath.Join(cfg.StateDir, ".lock"))
	chowned := map[string]int{}
	restoreEuid = func() int { return 0 }
	restoreChown = func(p string, uid, gid int) error {
		if uid != os.Getuid() {
			t.Errorf("%s given to uid %d", p, uid)
		}
		chowned[p]++
		return nil
	}
	t.Cleanup(func() { restoreEuid, restoreChown = os.Geteuid, os.Lchown })
	if _, err := RestoreState(context.Background(), restoreOpts(cfg, bundle)); err != nil {
		t.Fatal(err)
	}
	if chowned[filepath.Join(cfg.StateDir, ".lock")] == 0 {
		t.Error("the lock file the restore made is not the daemon's")
	}
	// the files were given away in their stage, before the rename: the path below the stage is the path below the
	// directory they are in now
	given := map[string]bool{}
	for p := range chowned {
		for _, base := range []string{cfg.DataDir, cfg.StateDir} {
			rel, ok := strings.CutPrefix(p, base+"/")
			if stage, below, _ := strings.Cut(rel, "/"); ok && strings.HasPrefix(stage, ".state-restore-") {
				given[filepath.Join(base, below)] = true
			}
		}
	}
	for _, top := range []string{"jailops.db", "seal.key", "secrets.key", "tls", "state/objects", "state/updates", "state/migrated-forwards.json"} {
		_ = filepath.WalkDir(filepath.Join(cfg.DataDir, top), func(p string, d fs.DirEntry, err error) error {
			if err == nil && !given[p] {
				t.Errorf("%s was not given to the daemon's user", p)
			}
			return nil
		})
	}
	// not root and not the owner: refused
	restoreEuid = func() int { return os.Getuid() + 1 }
	if _, err := RestoreState(context.Background(), restoreOpts(freshHost(t), bundle)); !api.IsCode(err, api.CodeForbidden) {
		t.Fatalf("another user restored: %v", err)
	}
}

// A rename that fails halfway puts back what was moved: the host is as it was.
func TestARestoreThatFailsHalfwayPutsTheFilesBack(t *testing.T) {
	bundle := bundleOf(t, newBundleRig(t))
	cfg := freshHost(t)
	// the first rename in state_dir fails: the data_dir half is done by then
	restoreRename = func(from, to string) error {
		if strings.HasPrefix(to, cfg.StateDir+string(filepath.Separator)) && !strings.Contains(to, "replaced-") {
			return fmt.Errorf("injected: rename %s", to)
		}
		return os.Rename(from, to)
	}
	t.Cleanup(func() { restoreRename = os.Rename })
	before := digest(t, cfg.DataDir)
	if _, err := RestoreState(context.Background(), restoreOpts(cfg, bundle)); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("the restore went through: %v", err)
	}
	sameTree(t, before, digest(t, cfg.DataDir))
}

// linkTo moves the file or directory p to target (relative to the directory of p, or absolute) and puts a symbolic link
// to it at p.
func linkTo(t *testing.T, p, target string) {
	t.Helper()
	moved := target
	if !filepath.IsAbs(target) {
		moved = filepath.Join(filepath.Dir(p), target)
	}
	if err := os.Rename(p, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
}

// Two restores in the same second, and directories an earlier one left, are kept apart: a restore never writes into,
// nor removes, a directory it did not make.
func TestRestoresInTheSameSecondKeepEachOthersFiles(t *testing.T) {
	cfg := freshHost(t)
	earlier := filepath.Join(cfg.DataDir, "restored-20261201T100000Z")
	put(t, filepath.Join(earlier, "jailopsd.yaml"), "an earlier restore's reference", 0o600)
	put(t, filepath.Join(cfg.DataDir, ".state-restore-20261201T100000Z", "left"), "a crashed run's stage", 0o600)
	// a failed restore leaves the earlier one's reference alone
	bad := bundleOf(t, newBundleRig(t))
	put(t, filepath.Join(bad, "seal.key"), "changed", 0o600)
	if _, err := RestoreState(context.Background(), restoreOpts(cfg, bad)); !api.IsCode(err, api.CodeInvalid) {
		t.Fatalf("a changed bundle: %v", err)
	}
	if got := readFile(t, filepath.Join(earlier, "jailopsd.yaml")); got != "an earlier restore's reference" {
		t.Fatalf("the earlier reference: %q", got)
	}
	first, err := RestoreState(context.Background(), restoreOpts(cfg, bundleOf(t, newBundleRig(t))))
	if err != nil {
		t.Fatal(err)
	}
	keep := map[string]map[string]string{}
	for _, d := range append([]string{earlier, first.Reference}, first.Replaced...) {
		keep[d] = digest(t, d)
	}
	o := restoreOpts(cfg, bundleOf(t, newBundleRig(t)))
	o.Replace = true // the host now has the objects of the first restore
	second, err := RestoreState(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range append([]string{second.Reference}, second.Replaced...) {
		if _, ok := keep[d]; ok {
			t.Errorf("the second restore used %s again", d)
		}
	}
	for d, before := range keep {
		sameTree(t, before, digest(t, d))
	}
	if readFile(t, filepath.Join(cfg.DataDir, ".state-restore-20261201T100000Z", "left")) != "a crashed run's stage" {
		t.Error("a directory the restore did not make was changed")
	}
}

// The backup credentials of this host are never in a bundle: when the configuration keeps them in data_dir/tls, which the
// restore replaces, they stay where they are.
func TestRestoreKeepsTheBackupCredentialsInTLS(t *testing.T) {
	cfg := freshHost(t)
	tlsDir := filepath.Join(cfg.DataDir, "tls")
	cfg.Backup = &BackupConf{KeyPath: filepath.Join(tlsDir, "backup.key"), PassphraseFile: filepath.Join(tlsDir, "backup", "pass")}
	cfg.Backup.Node.CertFile, cfg.Backup.Node.KeyFile = filepath.Join(tlsDir, "node.crt"), filepath.Join(cfg.DataDir, "node.key")
	creds := map[string]string{cfg.Backup.KeyPath: "host key", cfg.Backup.PassphraseFile: "pass", cfg.Backup.Node.CertFile: "client cert"}
	for p, v := range creds {
		put(t, p, v, 0o600)
	}
	if _, err := RestoreState(context.Background(), restoreOpts(cfg, bundleOf(t, newBundleRig(t)))); err != nil {
		t.Fatal(err)
	}
	for p, v := range creds {
		if raw, err := os.ReadFile(p); err != nil || string(raw) != v {
			t.Errorf("%s after the restore: %q %v", p, raw, err)
		}
	}
	if readFile(t, filepath.Join(tlsDir, "server.key")) != "key" {
		t.Error("tls/ is not the bundle's")
	}
}

// state_dir may be data_dir itself: the records and the files of data_dir have different names there.
func TestRestoreWithStateDirEqualToDataDir(t *testing.T) {
	cfg := freshHost(t)
	cfg.StateDir = cfg.DataDir
	if _, err := RestoreState(context.Background(), restoreOpts(cfg, bundleOf(t, newBundleRig(t)))); err != nil {
		t.Fatal(err)
	}
	if readFile(t, filepath.Join(cfg.DataDir, "objects", "Network", "lan.json")) != "{}" || readFile(t, filepath.Join(cfg.DataDir, "seal.key")) != "seal-key\n" {
		t.Fatal("the bundle is not in place")
	}
}

// The directories of state_dir need a path below them in the manifest and the files of state_dir are named exactly: a
// file where a directory belongs, or the other way round, never replaces one.
func TestRestorablePaths(t *testing.T) {
	for p, want := range map[string]bool{
		"jailops.db": true, "tls/server.key": true, "state/objects/Network/lan.json": true, "state/shell/web.json": true,
		"state/migrated-forwards.json": true, "state/host-dir-lost.json": true, "host/identity.json": true,
		"state/objects": false, "state/shell": false, "state/updates": false, "state/image-upgrades": false,
		"state/migrated-forwards.json/foo": false, "state/host-dir-lost.json/x": false, "state/boot-id": false, "tls": false,
		"../x": false, "/etc/passwd": false, "tls/../seal.key": false,
	} {
		if restorablePath(p) != want {
			t.Errorf("%s: %v, want %v", p, !want, want)
		}
	}
}

// A database without a schema (an empty file is one) is no database of a host.
func TestAnEmptyDatabaseIsRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "jailops.db")
	put(t, p, "", 0o600)
	if err := checkBundleDatabase(context.Background(), p, 0); !api.IsCode(err, api.CodeInvalid) {
		t.Fatalf("an empty database: %v", err)
	}
	// and a manifest that names no schema is refused before the database is opened
	bundle := bundleOf(t, newBundleRig(t))
	rewriteManifest(t, bundle, func(m *api.StateManifest) { m.Schema = 0 })
	root, err := os.OpenRoot(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := readStateManifest(root, bundle, "9.9.9"); !api.IsCode(err, api.CodeInvalid) || !strings.Contains(err.Error(), "schema") {
		t.Fatalf("a manifest without a schema: %v", err)
	}
}
