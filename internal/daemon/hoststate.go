package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"jailops.net/jailops/internal/hostbackup"
	"jailops.net/jailops/internal/schedule"
	"jailops.net/jailops/internal/service"
	"jailops.net/jailops/internal/store"
	"jailops.net/jailops/sdk/api"
)

// The state bundle is the host's own state as one consistent copy: the database, the seal key, the age identity of the
// sealed secrets, the TLS material, the configuration objects and the small records beside them, a reference copy of
// jailopsd.yaml, the applied host specifications and a manifest. Two consumers share the one assembly: the backup
// engine, which encrypts and uploads it (hostbackup.StateSource), and the dump to a directory of the host, which an
// external tool copies (`jailops backup state dump`).
//
// It holds the keys of the host in clear, as data_dir does: the bundle and its directories are 0600 and 0700 and owned
// by the daemon user. It never holds backup.key (that key encrypts the bundle), the operation journal, the helper's
// snapshots of host files, the rendered pf anchors or anything that belongs to this machine alone.

// stateDumpPolicy names the scheduled dump in the failures doctor shows.
const stateDumpPolicy = "state-dump"

const (
	stateBundleFormat   = 1
	stateManifestName   = "manifest.json"
	stateStagingName    = "state-bundle" // below data_dir: where the backup stages the bundle
	stateDumpStaging    = ".staging"     // below the dump directory
	stateObjectsPrefix  = "state"        // the objects and records of state_dir are below state/ in the bundle
	stateHostSpecPrefix = "host"
)

// stateRecords are the entries of state_dir the bundle carries: the configuration objects and the small records of
// the daemon that cannot be rebuilt. The rest of state_dir (rendered pf anchors, boot id, imports, the setup token, the
// backup catalog) is derived or belongs to this machine.
var stateRecords = []string{"objects", "updates", "image-upgrades", "shell", "migrated-forwards.json", "host-dir-lost.json"}

// stateBundle assembles the bundle. Its fields are read only after the daemon has started.
type stateBundle struct {
	db         *store.Store
	dataDir    string
	stateDir   string
	configPath string // jailopsd.yaml; empty when the daemon was given its configuration in memory
	// mountBase is mount_base: the dump never goes below it (the filesystems of the jails).
	mountBase string
	// operatorCert is true when listen.https.cert and key name the operator's own files, which are not in data_dir/tls.
	operatorCert bool
	// exclude lists files that must never be in the bundle even when they lie in data_dir/tls (the backup key, its
	// passphrase file, the client key of the node).
	exclude []string
	// mu lets one assembly run at a time: they share the staging directory.
	mu       sync.Mutex
	release  string
	hostUUID string
	hostname string
	now      func() time.Time
	// hostSpecs returns the applied host specifications by file name (identity.json, firewall.json) and the notes of
	// those it could not read. It is nil without the helper.
	hostSpecs func(ctx context.Context) (map[string][]byte, []string)
}

// stagingDir is where Stage assembles the bundle for the backup engine.
func (b *stateBundle) stagingDir() string { return filepath.Join(b.dataDir, stateStagingName) }

// stage assembles the bundle in the private staging directory and returns it with the function that removes it again and
// lets the next assembly start. A directory a crashed run left behind is removed first.
func (b *stateBundle) stage(ctx context.Context) (string, api.StateManifest, func(), error) {
	b.mu.Lock()
	dir := b.stagingDir()
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			_ = os.RemoveAll(dir)
			b.mu.Unlock()
		})
	}
	if err := os.RemoveAll(dir); err != nil {
		cleanup()
		return "", api.StateManifest{}, nil, fmt.Errorf("removing %s: %w", dir, err)
	}
	m, err := b.assemble(ctx, dir)
	if err != nil {
		cleanup()
		return "", m, nil, err
	}
	return dir, m, cleanup, nil
}

// Stage implements hostbackup.StateSource: the bundle in a private directory of the daemon, and the function that removes
// it. The directory is the daemon's own, so the backup reads it without a file agent.
func (b *stateBundle) Stage(ctx context.Context) (string, func(), error) {
	dir, _, cleanup, err := b.stage(ctx)
	return dir, cleanup, err
}

// bundleWriter collects the files of one assembly.
type bundleWriter struct {
	root    string
	exclude []string
	files   []api.StateFile
	notes   []string
}

func (w *bundleWriter) note(format string, args ...any) {
	w.notes = append(w.notes, fmt.Sprintf(format, args...))
}

// copy copies one file of the host into the bundle at rel and records its hash. A file that is gone by the time it is
// read is skipped without a word: the daemon replaces its own files by rename.
func (w *bundleWriter) copy(src, rel string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return w.write(rel, in)
}

func (w *bundleWriter) write(rel string, r io.Reader) error {
	dst := filepath.Join(w.root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), r)
	if err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	w.files = append(w.files, api.StateFile{Path: rel, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))})
	return nil
}

// hashFile records a file that was written in place (the database copy).
func (w *bundleWriter) hashFile(rel string) error {
	f, err := os.Open(filepath.Join(w.root, filepath.FromSlash(rel)))
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	w.files = append(w.files, api.StateFile{Path: rel, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))})
	return nil
}

// tree copies the regular files below src into the bundle below rel. skip, when it says so for a path relative to src,
// leaves that file or directory out. A missing src is not an error (a host that never wrote it).
func (w *bundleWriter) tree(src, rel string, skip func(rel string) bool) error {
	if _, err := os.Lstat(src); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		r, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if r == "." {
			return nil
		}
		if skip != nil && skip(filepath.ToSlash(r)) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		out := stateJoin(rel, filepath.ToSlash(r))
		if slices.Contains(w.exclude, p) {
			return nil
		}
		switch {
		case d.IsDir():
			return os.MkdirAll(filepath.Join(w.root, filepath.FromSlash(out)), 0o700)
		case d.Type().IsRegular():
			if err := w.copy(p, out); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		default:
			w.note("%s is not a regular file and is not included", out)
		}
		return nil
	})
}

// datasetVolumeObject reports whether the file is the stored object of a Volume that is backed by a dataset (or the copy
// the store keeps of its previous version). A volume backup makes its volume again and refuses a name that exists, so
// restoring the object with the state would make that restore impossible; a volume of a host directory has no backup and
// stays. A file that cannot be read or decoded is not a dataset volume: it is carried.
func datasetVolumeObject(path string) bool {
	if filepath.Base(filepath.Dir(path)) != "Volume" {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var o struct {
		Spec api.VolumeSpec `json:"spec"`
	}
	if json.Unmarshal(raw, &o) != nil {
		return false
	}
	return !o.Spec.IsHostDir()
}

func stateJoin(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, strings.Trim(p, "/"))
		}
	}
	return strings.Join(out, "/")
}

// assemble writes the bundle into dir, which is created 0700 and must not hold anything. It is the one function both
// consumers call. The database is copied with VACUUM INTO (never as a file: a copy of the file without its write-ahead
// log loses committed transactions) with the sessions purged; the other files are copied as they lie.
func (b *stateBundle) assemble(ctx context.Context, dir string) (api.StateManifest, error) {
	var m api.StateManifest
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return m, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return m, err
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) > 0 {
		return m, fmt.Errorf("the directory %s for the state bundle is not empty", dir)
	}
	w := &bundleWriter{root: dir, exclude: b.exclude}
	if err := b.db.BackupCopy(ctx, filepath.Join(dir, "jailops.db")); err != nil {
		return m, fmt.Errorf("copying the database: %w", err)
	}
	if err := w.hashFile("jailops.db"); err != nil {
		return m, err
	}
	schema, err := b.db.Version(ctx)
	if err != nil {
		return m, err
	}
	for _, name := range []string{"seal.key", "secrets.key"} {
		if err := w.copy(filepath.Join(b.dataDir, name), name); err != nil {
			return m, fmt.Errorf("copying %s: %w", name, err)
		}
	}
	if err := w.tree(filepath.Join(b.dataDir, "tls"), "tls", nil); err != nil {
		return m, fmt.Errorf("copying tls: %w", err)
	}
	if b.operatorCert {
		w.note("the certificate and key named by listen.https.cert and key are the operator's files and are not included")
	}
	if b.configPath != "" {
		if err := w.copy(b.configPath, "jailopsd.yaml"); err != nil {
			w.note("jailopsd.yaml could not be read (%v) and is not included", err)
		}
	}
	volumes := 0
	for _, rec := range stateRecords {
		src := filepath.Join(b.stateDir, rec)
		st, err := os.Lstat(src)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return m, err
		case st.IsDir():
			skip := func(rel string) bool { return strings.HasSuffix(rel, ".tmp") }
			if rec == "objects" {
				skip = func(rel string) bool {
					if strings.HasSuffix(rel, ".tmp") {
						return true
					}
					if dataset := datasetVolumeObject(filepath.Join(src, filepath.FromSlash(rel))); dataset {
						volumes++
						return true
					}
					return false
				}
			}
			if err := w.tree(src, stateJoin(stateObjectsPrefix, rec), skip); err != nil {
				return m, fmt.Errorf("copying %s: %w", rec, err)
			}
		case st.Mode().IsRegular():
			if err := w.copy(src, stateJoin(stateObjectsPrefix, rec)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return m, fmt.Errorf("copying %s: %w", rec, err)
			}
		}
	}
	if volumes > 0 {
		w.note("the objects of volumes backed by a dataset are not included: each comes back with its volume backup")
	}
	if b.hostSpecs != nil {
		specs, notes := b.hostSpecs(ctx)
		w.notes = append(w.notes, notes...)
		for _, name := range slices.Sorted(maps.Keys(specs)) {
			if err := w.write(stateJoin(stateHostSpecPrefix, name), strings.NewReader(string(specs[name]))); err != nil {
				return m, err
			}
		}
	}
	slices.SortFunc(w.files, func(a, c api.StateFile) int { return strings.Compare(a.Path, c.Path) })
	m = api.StateManifest{Format: stateBundleFormat, Release: b.release, Schema: schema, HostUUID: b.hostUUID, Hostname: b.hostname,
		Time: b.now().UTC(), Files: w.files, Notes: w.notes}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return m, err
	}
	if err := os.WriteFile(filepath.Join(dir, stateManifestName), append(raw, '\n'), 0o600); err != nil {
		return m, err
	}
	return m, nil
}

// hostSpecReader reads the host specifications the helper applied last (the identity and the firewall module) for the
// bundle. They are data for a person to apply again with the usual confirmation, never applied by a restore. A
// specification the helper does not answer is a note of the manifest, not a failure of the bundle.
func hostSpecReader(h service.HostSystem) func(ctx context.Context) (map[string][]byte, []string) {
	if h == nil {
		return nil
	}
	return func(ctx context.Context) (map[string][]byte, []string) {
		out := map[string][]byte{}
		var notes []string
		put := func(name string, v any) {
			raw, err := json.MarshalIndent(v, "", "  ")
			if err != nil {
				notes = append(notes, fmt.Sprintf("%s could not be encoded: %v", name, err))
				return
			}
			out[name] = append(raw, '\n')
		}
		if st, err := h.HostIdentityRead(ctx); err != nil {
			notes = append(notes, "the applied host identity could not be read: "+err.Error())
		} else if st.Applied != nil {
			put("identity.json", st.Applied)
		}
		if fw, ok := h.(service.HostFirewallSystem); ok {
			if st, err := fw.HostFirewallRead(ctx); err != nil {
				notes = append(notes, "the applied host firewall could not be read: "+err.Error())
			} else if st.Applied != nil {
				put("firewall.json", st.Applied)
			}
		}
		return out, notes
	}
}

// ---- the dump to a directory of the host ----

// checkDumpDir applies the path rules of backup.state_dump_dir and of the directory a dump is asked for: absolute, clean,
// not the root, outside data_dir, state_dir and mount_base (the bundle holds the keys that live in the first two, a dump
// into them would be carried by the next one, and the third holds the jails' filesystems), and not containing them.
// The rules are checked in this order, so the message is always the same for the same path.
func checkDumpDir(dir, dataDir, stateDir, mountBase string) error {
	switch {
	case dir == "":
		return errors.New("no directory is given")
	case !filepath.IsAbs(dir) || filepath.Clean(dir) != dir:
		return fmt.Errorf("%q must be a clean absolute path", dir)
	case dir == "/":
		return errors.New("the root directory cannot hold the dump")
	}
	for _, r := range []struct{ name, p string }{{"data_dir", dataDir}, {"state_dir", stateDir}, {"mount_base", mountBase}} {
		if r.p == "" {
			continue
		}
		if rel, err := filepath.Rel(r.p, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
			return fmt.Errorf("%s lies inside %s (%s): choose a directory outside it", dir, r.name, r.p)
		}
		if rel, err := filepath.Rel(dir, r.p); err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
			return fmt.Errorf("%s (%s) lies inside %s: choose a directory outside it", r.name, r.p, dir)
		}
	}
	return nil
}

// evalOrSelf resolves the symbolic links of a path that exists and returns any other path as it is.
func evalOrSelf(p string) string {
	if p == "" {
		return p
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}

// prepareDumpDir makes the directory when it does not exist (0700) and checks the one that is there: a real directory
// (not a link) of the daemon's own user that nobody else can enter or write, as the scratch directory of a restore test
// is. The dump holds the keys of the host, and whoever can write the directory could plant a link in it.
func prepareDumpDir(dir string) error {
	st, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("%w (create it as the daemon's user: install -d -o jailops -g jailops -m 0700 %s)", err, dir)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
		st, err = os.Lstat(dir)
	}
	if err != nil {
		return err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	switch {
	case st.Mode()&fs.ModeSymlink != 0 || !st.IsDir():
		return fmt.Errorf("%s is not a directory (a symbolic link is not followed)", dir)
	case !ok || int(owner.Uid) != os.Geteuid():
		return fmt.Errorf("%s is not owned by the daemon's user: chown jailops %s", dir, dir)
	case st.Mode().Perm()&0o007 != 0:
		return fmt.Errorf("%s is accessible by everyone (mode %04o): chmod o-rwx %s", dir, st.Mode().Perm(), dir)
	case st.Mode().Perm()&0o020 != 0:
		return fmt.Errorf("%s is writable by its group (mode %04o): chmod g-w %s", dir, st.Mode().Perm(), dir)
	}
	return nil
}

// dump writes the bundle into dir and replaces what an earlier dump left there: one rolling copy, each file replaced by
// a rename, manifest.json last, and the files the earlier manifest listed that the new one does not removed. A file of
// the directory that no manifest of ours named is never touched. Everything below dir goes through an os.Root, so a
// link inside the directory (planted, or named by a forged manifest) cannot take a write or a removal out of it. The
// bundle is assembled in the daemon's private staging directory, and one dump or backup runs at a time. A copy taken
// while a dump runs can mix two states (and holds *.dumping files); manifest.json has the hashes to tell, and the next
// copy is whole.
func (b *stateBundle) dump(ctx context.Context, dir string) (api.StateManifest, error) {
	invalid := func(err error) error { return api.Errorf(api.CodeInvalid, "state dump: %v", err) }
	if err := checkDumpDir(dir, b.dataDir, b.stateDir, b.mountBase); err != nil {
		return api.StateManifest{}, invalid(err)
	}
	if err := prepareDumpDir(dir); err != nil {
		return api.StateManifest{}, invalid(err)
	}
	if err := checkDumpDir(evalOrSelf(dir), evalOrSelf(b.dataDir), evalOrSelf(b.stateDir), evalOrSelf(b.mountBase)); err != nil {
		return api.StateManifest{}, invalid(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return api.StateManifest{}, invalid(err)
	}
	defer root.Close()
	stage, m, cleanup, err := b.stage(ctx)
	if err != nil {
		return m, err
	}
	defer cleanup()
	var old api.StateManifest
	if raw, err := root.ReadFile(stateManifestName); err == nil {
		_ = json.Unmarshal(raw, &old)
	}
	for _, f := range m.Files {
		if err := copyInto(root, stage, f.Path); err != nil {
			return m, fmt.Errorf("writing %s to %s: %w", f.Path, dir, err)
		}
	}
	if err := copyInto(root, stage, stateManifestName); err != nil {
		return m, fmt.Errorf("writing %s to %s: %w", stateManifestName, dir, err)
	}
	keep := map[string]bool{}
	for _, f := range m.Files {
		keep[f.Path] = true
	}
	for _, f := range old.Files {
		if keep[f.Path] || !safeRel(f.Path) {
			continue
		}
		if root.Remove(filepath.FromSlash(f.Path)) == nil {
			removeEmptyParents(root, filepath.Dir(filepath.FromSlash(f.Path)))
		}
	}
	return m, nil
}

// copyInto copies one file of the staged bundle to its place in the dump directory: a temporary name, then a rename over
// the old file, both through the root.
func copyInto(root *os.Root, stage, rel string) error {
	src, err := os.Open(filepath.Join(stage, filepath.FromSlash(rel)))
	if err != nil {
		return err
	}
	defer src.Close()
	name := filepath.FromSlash(rel)
	if d := filepath.Dir(name); d != "." {
		if err := root.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	tmp := name + ".dumping"
	_ = root.Remove(tmp)
	out, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, src); err != nil {
		out.Close()
		_ = root.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	if err := root.Rename(tmp, name); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	return nil
}

// safeRel reports whether a path of an old manifest stays inside the directory it is joined to.
func safeRel(rel string) bool {
	return rel != "" && !filepath.IsAbs(rel) && filepath.IsLocal(filepath.FromSlash(rel))
}

// removeEmptyParents removes dir and its parents up to the root while they are empty.
func removeEmptyParents(root *os.Root, dir string) {
	for dir != "." && dir != "" {
		if root.Remove(dir) != nil {
			return
		}
		dir = filepath.Dir(dir)
	}
}

// ---- the schedule of the dump ----

// stateDumpLoop writes the dump to dir on the cron expression until ctx ends. The expression and the directory were
// checked when the configuration was read.
func (d *Daemon) stateDumpLoop(ctx context.Context, bundle *stateBundle, expr, dir string) {
	spec, err := schedule.Parse(expr)
	if err != nil {
		d.log.Error("state dump: the schedule is invalid", "schedule", expr, "err", err)
		return
	}
	for {
		next, ok := spec.Next(d.opts.Now(), time.UTC)
		if !ok {
			return
		}
		t := time.NewTimer(max(next.Sub(d.opts.Now()), time.Second))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		m, err := bundle.dump(ctx, dir)
		if err != nil {
			d.log.Error("state dump failed", "dir", dir, "err", err)
		} else {
			d.log.Info("state dump written", "dir", dir, "files", len(m.Files))
		}
		// a failed dump is told the way a failed backup is: jailops doctor (backup.recent) and an event
		if d.backups != nil {
			if s, e := d.backups.late.get(); e == nil {
				s.BackupResult("", stateDumpPolicy, hostbackup.StateJailName, err)
			}
		}
	}
}
