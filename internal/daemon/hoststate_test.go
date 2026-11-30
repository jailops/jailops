package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"jailops.net/jailops/internal/store"
	"jailops.net/jailops/sdk/api"
)

type bundleRig struct {
	b        *stateBundle
	db       *store.Store
	data     string
	stateDir string
	cfgPath  string
}

func put(t *testing.T, p, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

// newBundleRig makes a data directory and a state directory the way a running host has them: what the bundle carries
// and what it must leave out.
func newBundleRig(t *testing.T) *bundleRig {
	t.Helper()
	root := t.TempDir()
	r := &bundleRig{data: filepath.Join(root, "data"), stateDir: filepath.Join(root, "data", "state"), cfgPath: filepath.Join(root, "etc", "jailopsd.yaml")}
	db, err := store.Open(filepath.Join(r.data, "jailops.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	r.db = db
	ctx := context.Background()
	if err := db.Meta.Set(ctx, "host_uuid", "11111111-2222-4333-8444-555555555555"); err != nil {
		t.Fatal(err)
	}
	if err := db.Users.Create(ctx, store.User{ID: "u1", Name: "alice", PasswordHash: "$argon2id$x", Permission: api.PermAdmin}); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("sid"))
	if _, err := db.Sessions.Create(ctx, sum[:], "u1", "csrf", "::1"); err != nil {
		t.Fatal(err)
	}
	// what the bundle carries
	put(t, filepath.Join(r.data, "seal.key"), "seal-key\n", 0o600)
	put(t, filepath.Join(r.data, "secrets.key"), "AGE-SECRET-KEY-1TEST\n", 0o600)
	put(t, filepath.Join(r.data, "tls", "server.crt"), "cert", 0o644)
	put(t, filepath.Join(r.data, "tls", "server.key"), "key", 0o600)
	put(t, filepath.Join(r.data, "tls", "choice.json"), "{}", 0o600)
	put(t, filepath.Join(r.data, "tls", "acme", "account.key"), "acme-account", 0o600)
	put(t, r.cfgPath, "pool: tank\n", 0o640)
	put(t, filepath.Join(r.stateDir, "objects", "Network", "lan.json"), "{}", 0o640)
	put(t, filepath.Join(r.stateDir, "objects", "Network", "lan.json.previous"), "{}", 0o640)
	put(t, filepath.Join(r.stateDir, "objects", "Project", "web.json"), "{}", 0o640)
	put(t, filepath.Join(r.stateDir, "objects", "Volume", "data.json"), `{"kind":"Volume","spec":{"storage":"default"}}`, 0o640)
	put(t, filepath.Join(r.stateDir, "objects", "Volume", "data.json.previous"), `{"kind":"Volume","spec":{"storage":"default"}}`, 0o640)
	put(t, filepath.Join(r.stateDir, "objects", "Volume", "shared.json"), `{"kind":"Volume","spec":{"path":"/srv/shared"}}`, 0o640)
	put(t, filepath.Join(r.stateDir, "updates", "web_a.json"), "[]", 0o640)
	put(t, filepath.Join(r.stateDir, "image-upgrades", "freebsd-15-1.json"), "[]", 0o640)
	put(t, filepath.Join(r.stateDir, "shell", "web_a.json"), "{}", 0o640)
	put(t, filepath.Join(r.stateDir, "migrated-forwards.json"), "[]", 0o640)
	// what it must not carry
	put(t, filepath.Join(r.data, "backup.key"), "THE-HOST-KEY", 0o600)
	put(t, filepath.Join(r.data, "journal", "op1.json"), "{}", 0o600)
	put(t, filepath.Join(r.data, "backups", "jailops-20260101.db"), "old copy", 0o600)
	put(t, filepath.Join(r.data, "jailops.db.before-schema-3"), "old", 0o600)
	put(t, filepath.Join(r.stateDir, "objects", "Network", "half.json.tmp"), "torn", 0o600)
	put(t, filepath.Join(r.stateDir, "rendered", "pf", "web.conf"), "pass", 0o640)
	put(t, filepath.Join(r.stateDir, "rendered", "pipes.json"), "{}", 0o640)
	put(t, filepath.Join(r.stateDir, "boot-id"), "boot", 0o640)
	put(t, filepath.Join(r.stateDir, "pending-pf-kills.json"), "[]", 0o640)
	put(t, filepath.Join(r.stateDir, "setup", "token.json"), "{}", 0o600)
	put(t, filepath.Join(r.stateDir, "backup-catalog.json"), "{}", 0o640)
	put(t, filepath.Join(r.stateDir, "imports", "x"), "x", 0o640)
	put(t, filepath.Join(r.stateDir, "host-state", "leftover"), "x", 0o640)
	r.b = &stateBundle{db: db, dataDir: r.data, stateDir: r.stateDir, mountBase: filepath.Join(root, "mount"), configPath: r.cfgPath, release: "9.9.9", hostUUID: "11111111-2222-4333-8444-555555555555",
		hostname: "h1", now: func() time.Time { return time.Date(2026, 11, 30, 3, 0, 0, 0, time.UTC) },
		hostSpecs: func(context.Context) (map[string][]byte, []string) {
			return map[string][]byte{"firewall.json": []byte("{\"template\":\"default\"}\n"), "identity.json": []byte("{\"hostname\":\"h1\"}\n")},
				[]string{"the applied host identity could not be read: helper busy"}
		}}
	return r
}

// wantPaths is the golden list of what the bundle holds.
var wantPaths = []string{
	"host/firewall.json",
	"host/identity.json",
	"jailopsd.yaml",
	"jailops.db",
	"seal.key",
	"secrets.key",
	"state/image-upgrades/freebsd-15-1.json",
	"state/migrated-forwards.json",
	"state/objects/Network/lan.json",
	"state/objects/Network/lan.json.previous",
	"state/objects/Project/web.json",
	"state/objects/Volume/shared.json",
	"state/shell/web_a.json",
	"state/updates/web_a.json",
	"tls/acme/account.key",
	"tls/choice.json",
	"tls/server.crt",
	"tls/server.key",
}

// filesOf lists the regular files below dir, with slashes, and checks the modes: 0600 for a file, 0700 for a directory.
func filesOf(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		switch {
		case d.IsDir() && info.Mode().Perm() != 0o700:
			t.Errorf("directory %s has mode %04o, want 0700", rel, info.Mode().Perm())
		case d.Type().IsRegular():
			if info.Mode().Perm() != 0o600 {
				t.Errorf("file %s has mode %04o, want 0600", rel, info.Mode().Perm())
			}
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

func TestTheBundleHoldsTheStateAndNothingElse(t *testing.T) {
	r := newBundleRig(t)
	dir := filepath.Join(t.TempDir(), "bundle")
	m, err := r.b.assemble(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	got := filesOf(t, dir)
	want := append(slices.Clone(wantPaths), "manifest.json")
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("the bundle holds\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, f := range got {
		raw, _ := os.ReadFile(filepath.Join(dir, f))
		if strings.Contains(string(raw), "THE-HOST-KEY") || strings.Contains(string(raw), "old copy") {
			t.Errorf("%s holds what must stay out", f)
		}
	}
	// the manifest lists every file but itself, with the right size and hash
	var listed []string
	for _, f := range m.Files {
		listed = append(listed, f.Path)
		raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f.Path)))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if f.Size != int64(len(raw)) || f.SHA256 != hex.EncodeToString(sum[:]) {
			t.Errorf("%s: manifest says %d bytes %s, file has %d bytes %x", f.Path, f.Size, f.SHA256, len(raw), sum)
		}
	}
	if !slices.IsSorted(listed) || !slices.Equal(listed, sortedCopy(wantPaths)) {
		t.Errorf("the manifest lists %v", listed)
	}
	if m.Format != 1 || m.Release != "9.9.9" || m.HostUUID != "11111111-2222-4333-8444-555555555555" || m.Hostname != "h1" || m.Schema != store.SchemaVersion() ||
		!m.Time.Equal(time.Date(2026, 11, 30, 3, 0, 0, 0, time.UTC)) {
		t.Errorf("manifest %+v", m)
	}
	if len(m.Notes) != 2 || !strings.Contains(strings.Join(m.Notes, "\n"), "helper busy") || !strings.Contains(strings.Join(m.Notes, "\n"), "volumes backed by a dataset") {
		t.Errorf("notes %v", m.Notes)
	}
	// manifest.json on disk is the manifest returned
	var onDisk api.StateManifest
	raw, _ := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err := json.Unmarshal(raw, &onDisk); err != nil || len(onDisk.Files) != len(m.Files) || onDisk.Schema != m.Schema {
		t.Errorf("manifest.json: %v %+v", err, onDisk)
	}
	// the live files are untouched
	if _, err := os.Stat(filepath.Join(r.stateDir, "host-state", "leftover")); err != nil {
		t.Errorf("assembling changed the state directory: %v", err)
	}
}

func sortedCopy(l []string) []string {
	l = slices.Clone(l)
	slices.Sort(l)
	return l
}

func TestTheDatabaseCopyOpensHasNoSessionsAndIsTheHostsOwn(t *testing.T) {
	r := newBundleRig(t)
	dir := filepath.Join(t.TempDir(), "bundle")
	m, err := r.b.assemble(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	copyPath := filepath.Join(dir, "jailops.db")
	v, probs, err := store.OpenReadOnlyCheck(context.Background(), copyPath)
	if err != nil || len(probs) != 0 || v != m.Schema {
		t.Fatalf("integrity check: version %d, %v, %v", v, probs, err)
	}
	c, err := store.Open(copyPath, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	if n, _ := c.Sessions.Count(ctx); n != 0 {
		t.Errorf("the copy holds %d sessions", n)
	}
	if n, _ := r.db.Sessions.Count(ctx); n != 1 {
		t.Errorf("the live database lost its session (%d)", n)
	}
	if id, err := c.Meta.Get(ctx, "host_uuid"); err != nil || id != m.HostUUID {
		t.Errorf("host uuid %q %v", id, err)
	}
	if u, err := c.Users.GetByName(ctx, "alice"); err != nil || u.ID != "u1" {
		t.Errorf("user: %v", err)
	}
}

// The copy is made while the daemon writes: every copy must be whole, whatever the writer does.
func TestTheBundleIsConsistentWhileTheStoreIsWrittenTo(t *testing.T) {
	r := newBundleRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	var wrote atomic.Int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; ctx.Err() == nil; i++ {
			if _, err := r.db.Audit.Append(context.Background(), store.AuditEntry{Actor: "alice", Method: "POST", Route: "/x", Result: "ok", Detail: strings.Repeat("d", 200)}); err != nil {
				t.Error(err)
				return
			}
			wrote.Add(1)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; ctx.Err() == nil; i++ {
			sum := sha256.Sum256([]byte{byte(i), byte(i >> 8), byte(i >> 16)})
			if _, err := r.db.Sessions.Create(context.Background(), sum[:], "u1", "csrf", "::1"); err != nil {
				t.Error(err)
				return
			}
			_ = r.db.Meta.Set(context.Background(), "counter", strings.Repeat("x", i%50))
		}
	}()
	for wrote.Load() < 20 {
		time.Sleep(time.Millisecond)
	}
	for i := 0; i < 15; i++ {
		dir := filepath.Join(t.TempDir(), "bundle")
		before := wrote.Load()
		m, err := r.b.assemble(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		v, probs, err := store.OpenReadOnlyCheck(context.Background(), filepath.Join(dir, "jailops.db"))
		if err != nil || len(probs) != 0 || v != m.Schema {
			t.Fatalf("copy %d (after %d writes): version %d, %v, %v", i, before, v, probs, err)
		}
		c, err := store.Open(filepath.Join(dir, "jailops.db"), store.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := c.Sessions.Count(context.Background()); n != 0 {
			t.Fatalf("copy %d holds %d sessions", i, n)
		}
		if id, err := c.Meta.Get(context.Background(), "host_uuid"); err != nil || id != m.HostUUID {
			t.Fatalf("copy %d: host uuid %q %v", i, id, err)
		}
		c.Close()
	}
	cancel()
	wg.Wait()
}

func TestStageIsPrivateAndCleansUp(t *testing.T) {
	r := newBundleRig(t)
	// a crashed run left a directory behind
	put(t, filepath.Join(r.b.stagingDir(), "stale-secret"), "x", 0o600)
	dir, cleanup, err := r.b.Stage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if dir != r.b.stagingDir() {
		t.Fatalf("staged in %s", dir)
	}
	got := filesOf(t, dir)
	if slices.Contains(got, "stale-secret") || !slices.Contains(got, "manifest.json") || !slices.Contains(got, "seal.key") {
		t.Fatalf("staged %v", got)
	}
	cleanup()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the staged directory is still there: %v", err)
	}
	// a failed assembly leaves nothing: the key files are missing
	if err := os.Remove(filepath.Join(r.data, "secrets.key")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.b.Stage(context.Background()); err == nil || !strings.Contains(err.Error(), "secrets.key") {
		t.Fatalf("staging without secrets.key: %v", err)
	}
	if _, err := os.Stat(r.b.stagingDir()); !os.IsNotExist(err) {
		t.Fatalf("a failed staging left %s: %v", r.b.stagingDir(), err)
	}
}

func TestTheBundleNotesWhatItCannotCarry(t *testing.T) {
	r := newBundleRig(t)
	r.b.operatorCert = true
	r.b.hostSpecs = nil
	r.b.configPath = filepath.Join(t.TempDir(), "missing.yaml")
	if err := os.Symlink("/etc/passwd", filepath.Join(r.data, "tls", "link")); err != nil {
		t.Fatal(err)
	}
	m, err := r.b.assemble(context.Background(), filepath.Join(t.TempDir(), "bundle"))
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(m.Notes, "\n")
	for _, want := range []string{"listen.https.cert", "jailopsd.yaml could not be read", "tls/link is not a regular file"} {
		if !strings.Contains(joined, want) {
			t.Errorf("notes lack %q: %v", want, m.Notes)
		}
	}
	for _, f := range m.Files {
		if strings.HasPrefix(f.Path, "host/") || f.Path == "jailopsd.yaml" || f.Path == "tls/link" {
			t.Errorf("%s is in the bundle", f.Path)
		}
	}
}

func TestDumpDirRules(t *testing.T) {
	const data, state, mount = "/var/db/jailops", "/var/db/jailops/state", "/usr/local/jailops"
	for _, c := range []struct {
		dir  string
		want string // "" is accepted
	}{
		{"/var/backups/jailops", ""},
		{"/srv/state-dump", ""},
		{"", "no directory"},
		{"var/backups", "absolute"},
		{"/var/backups/../db", "absolute"},
		{"/var/backups/jailops/", "absolute"},
		{"/", "root directory"},
		{"/var/db/jailops", "inside data_dir"},
		{"/var/db/jailops/dump", "inside data_dir"},
		{"/var/db", "lies inside"},
		{"/var", "lies inside"},
		{"/usr/local/jailops/dump", "inside mount_base"},
		{"/usr/local", "lies inside"},
	} {
		err := checkDumpDir(c.dir, data, state, mount)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%q: %v", c.dir, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%q: %v, want %q", c.dir, err, c.want)
		}
	}
	// a state directory outside the data directory is held to the same rule
	if err := checkDumpDir("/srv/state/x", "/var/db/jailops", "/srv/state", "/usr/local/jailops"); err == nil {
		t.Error("a dump inside state_dir was accepted")
	}
}

func TestDumpReplacesTheCopyAndKeepsTheRest(t *testing.T) {
	r := newBundleRig(t)
	dir := filepath.Join(t.TempDir(), "backups", "jailops")
	ctx := context.Background()
	m1, err := r.b.dump(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Fatalf("the dump directory has mode %04o", st.Mode().Perm())
	}
	got := filesOf(t, dir)
	want := append(slices.Clone(wantPaths), "manifest.json")
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("the dump holds\n%s", strings.Join(got, "\n"))
	}
	if _, err := os.Stat(filepath.Join(dir, ".staging")); !os.IsNotExist(err) {
		t.Fatalf("the staging directory is left: %v", err)
	}
	// a file of the operator's, which no manifest of ours names
	put(t, filepath.Join(dir, "README.local"), "mine", 0o600)

	// the host changes: a key is replaced, an object is gone, a new object comes
	put(t, filepath.Join(r.data, "seal.key"), "new-seal-key\n", 0o600)
	if err := os.Remove(filepath.Join(r.stateDir, "objects", "Network", "lan.json.previous")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(r.data, "tls", "acme")); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(r.stateDir, "objects", "Storage", "fast.json"), "{}", 0o640)
	m2, err := r.b.dump(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "seal.key"))
	if string(raw) != "new-seal-key\n" {
		t.Errorf("seal.key was not replaced: %q", raw)
	}
	for _, gone := range []string{"state/objects/Network/lan.json.previous", "tls/acme/account.key"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(gone))); !os.IsNotExist(err) {
			t.Errorf("%s was not removed: %v", gone, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "tls", "acme")); !os.IsNotExist(err) {
		t.Errorf("the empty directory tls/acme was left")
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "README.local")); err != nil || string(raw) != "mine" {
		t.Errorf("a file that is not ours was touched: %q %v", raw, err)
	}
	// the manifest on disk is the new one and matches the files
	var onDisk api.StateManifest
	raw, _ = os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err := json.Unmarshal(raw, &onDisk); err != nil || len(onDisk.Files) != len(m2.Files) {
		t.Fatalf("manifest.json: %v", err)
	}
	for _, f := range onDisk.Files {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f.Path)))
		sum := sha256.Sum256(b)
		if err != nil || hex.EncodeToString(sum[:]) != f.SHA256 {
			t.Errorf("%s does not match the manifest: %v", f.Path, err)
		}
	}
	if len(m2.Files) != len(m1.Files)-2+1 {
		t.Errorf("files %d then %d", len(m1.Files), len(m2.Files))
	}
	// nothing was written outside the directory
	if ents, _ := os.ReadDir(filepath.Dir(dir)); len(ents) != 1 {
		t.Errorf("the parent holds %d entries", len(ents))
	}
}

func TestDumpRefusesUnsafeDirectories(t *testing.T) {
	r := newBundleRig(t)
	ctx := context.Background()
	base := t.TempDir()
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	group := filepath.Join(base, "group")
	if err := os.Mkdir(group, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(group, 0o750); err != nil {
		t.Fatal(err)
	}
	gw := filepath.Join(base, "groupwrite")
	if err := os.Mkdir(gw, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(gw, 0o770); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "file")
	put(t, file, "x", 0o600)
	link := filepath.Join(base, "link")
	if err := os.Symlink(group, link); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ dir, want string }{
		{open, "accessible by everyone"},
		{gw, "writable by its group"},
		{filepath.Join(r.b.mountBase, "dump"), "inside mount_base"},
		{file, "not a directory"},
		{link, "not a directory"},
		{filepath.Join(r.data, "dump"), "inside data_dir"},
		{"relative/dir", "absolute"},
		{"", "no directory"},
	} {
		_, err := r.b.dump(ctx, c.dir)
		if !api.IsCode(err, api.CodeInvalid) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want invalid %q", c.dir, err, c.want)
		}
	}
	if _, err := os.Stat(filepath.Join(open, "manifest.json")); !os.IsNotExist(err) {
		t.Error("a dump was written into a directory open to everyone")
	}
	// a directory open to its group only is the borgmatic case: accepted, mode kept
	if _, err := r.b.dump(ctx, group); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(group); st.Mode().Perm() != 0o750 {
		t.Errorf("the mode of the directory was changed to %04o", st.Mode().Perm())
	}
}

func TestTheDumpScheduleWritesTheDump(t *testing.T) {
	r := newBundleRig(t)
	dir := filepath.Join(t.TempDir(), "dump")
	// half a second before a minute boundary: the next slot of "* * * * *" is a second away
	now := time.Date(2026, 11, 30, 3, 0, 59, 500_000_000, time.UTC)
	d := &Daemon{opts: Options{Now: func() time.Time { return now }}, log: slog.New(slog.DiscardHandler)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.stateDumpLoop(ctx, r.b, "* * * * *", dir); close(done) }()
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "manifest.json")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the scheduled dump was not written")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	if got := filesOf(t, dir); !slices.Contains(got, "jailops.db") || !slices.Contains(got, "manifest.json") {
		t.Fatalf("the dump holds %v", got)
	}
}

// the service of the host gets the schedule of the configuration
func TestTheServiceGetsTheStateSchedule(t *testing.T) {
	const section = "pool: tank\nbackup:\n  node: {address: \"n:1\", fingerprint: \"ab\", cert_file: /c, key_file: /k}\n"
	log := slog.New(slog.DiscardHandler)
	cfg, err := Decode(strings.NewReader(section))
	if err != nil {
		t.Fatal(err)
	}
	if hc := hostbackupConfig(cfg.Backup, "h", log, &lateSvc{}); hc.StateSchedule != DefaultStateSchedule {
		t.Errorf("the default: %q", hc.StateSchedule)
	}
	cfg, _ = Decode(strings.NewReader(section + "  state_schedule:\n"))
	if hc := hostbackupConfig(cfg.Backup, "h", log, &lateSvc{}); hc.StateSchedule != "" {
		t.Errorf("a bare key: %q", hc.StateSchedule)
	}
	cfg, _ = Decode(strings.NewReader(section + "  state_schedule: off\n"))
	if hc := hostbackupConfig(cfg.Backup, "h", log, &lateSvc{}); hc.StateSchedule != "" {
		t.Errorf("off: %q", hc.StateSchedule)
	}
	cfg, _ = Decode(strings.NewReader(section + "  state_schedule: \"15 4 * * 1\"\n"))
	if hc := hostbackupConfig(cfg.Backup, "h", log, &lateSvc{}); hc.StateSchedule != "15 4 * * 1" {
		t.Errorf("custom: %q", hc.StateSchedule)
	}
}

// Someone who can write the dump directory plants a link and a forged manifest: the next dump must neither remove nor
// write anything outside the directory.
func TestADumpDoesNotFollowALinkOutOfTheDirectory(t *testing.T) {
	r := newBundleRig(t)
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "dump")
	if _, err := r.b.dump(ctx, dir); err != nil {
		t.Fatal(err)
	}
	// attack A: evil -> a directory with a file the daemon owns, and a manifest that lists evil/precious
	outside := filepath.Join(t.TempDir(), "outside")
	put(t, filepath.Join(outside, "precious"), "keys", 0o600)
	if err := os.Symlink(outside, filepath.Join(dir, "evil")); err != nil {
		t.Fatal(err)
	}
	forged := api.StateManifest{Format: 1, Files: []api.StateFile{{Path: "evil/precious"}, {Path: "../outside/precious"}, {Path: "evil/../../outside/precious"}}}
	raw, _ := json.Marshal(forged)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := r.b.dump(ctx, dir); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := os.ReadFile(filepath.Join(outside, "precious")); err != nil || string(b) != "keys" {
		t.Fatalf("a dump removed or changed a file outside its directory: %q %v", b, err)
	}
	// attack B: tls is a link to a directory outside, where the keys of the bundle would land
	if err := os.Remove(filepath.Join(dir, "evil")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(dir, "tls")); err != nil {
		t.Fatal(err)
	}
	sink := filepath.Join(t.TempDir(), "sink")
	if err := os.Mkdir(sink, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sink, filepath.Join(dir, "tls")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.b.dump(ctx, dir); err == nil {
		t.Fatal("a dump went through a link at tls/")
	}
	if ents, _ := os.ReadDir(sink); len(ents) != 0 {
		t.Fatalf("the keys of the bundle were written outside the dump directory: %v", ents)
	}
	// the staging directory of the daemon is gone after the refusals
	if _, err := os.Stat(r.b.stagingDir()); !os.IsNotExist(err) {
		t.Fatalf("the staging directory is left: %v", err)
	}
}

// A scheduled dump, a dump by hand and the backup stage at the same time: each one is whole, none removes another's file.
func TestConcurrentDumpsAndStagesAreSerialised(t *testing.T) {
	r := newBundleRig(t)
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "dump")
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := r.b.dump(ctx, dir); err != nil {
				errs <- err
			}
		}()
	}
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d, cleanup, err := r.b.Stage(ctx)
			if err != nil {
				errs <- err
				return
			}
			defer cleanup()
			if _, err := os.Stat(filepath.Join(d, "manifest.json")); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	var m api.StateManifest
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil || json.Unmarshal(raw, &m) != nil {
		t.Fatalf("manifest.json: %v", err)
	}
	for _, f := range m.Files {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f.Path)))
		sum := sha256.Sum256(b)
		if err != nil || hex.EncodeToString(sum[:]) != f.SHA256 {
			t.Errorf("%s does not match the manifest: %v", f.Path, err)
		}
	}
	if v, probs, err := store.OpenReadOnlyCheck(ctx, filepath.Join(dir, "jailops.db")); err != nil || len(probs) != 0 || v != m.Schema {
		t.Fatalf("the database of the dump: %d %v %v", v, probs, err)
	}
	got := filesOf(t, dir)
	for _, f := range got {
		if strings.HasSuffix(f, ".dumping") {
			t.Errorf("a temporary file is left: %s", f)
		}
	}
}
