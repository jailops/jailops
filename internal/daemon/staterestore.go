package daemon

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"jailops.net/jailops/internal/hostbackup"
	"jailops.net/jailops/internal/priv"
	"jailops.net/jailops/internal/store"
	"jailops.net/jailops/sdk/api"
)

// The restore of the host's state puts a state bundle back: the database, seal.key, secrets.key, tls/ and the records of
// state_dir. It runs while jailopsd is stopped (`jailopsd restore-state`), because it replaces the files the daemon holds
// open, and it holds the lock of state_dir that the daemon takes at start, so the daemon cannot start halfway through.
// It never migrates: the database is migrated forward by the next start, as after any upgrade.
//
// The order is what makes it safe: the manifest is checked, then every file is copied next to its place (a hidden
// directory in data_dir and one in state_dir, the same filesystems as the files it replaces) and its size and sha256
// compared, then the database copy is opened read-only for its schema. Only then are the current files moved aside, to
// replaced-<time> in the same directory, and the new ones renamed into place. A rename that fails puts back what was
// moved.

// StateRestoreOptions are the inputs of RestoreState.
type StateRestoreOptions struct {
	// Config is the configuration of this host (data_dir, state_dir, the backup section).
	Config Config
	// Dir is a directory with a bundle (a dump). Empty with FromNode.
	Dir string
	// FromNode takes the bundle from the backup node of the configuration, with the host key. Without Snapshot the
	// state backups of the repository are listed and nothing is restored.
	FromNode bool
	Snapshot string
	// Replace allows a restore over a host that has state of its own (objects besides the default storage).
	Replace bool
	// Version is the release of this binary: a bundle of a newer release is refused.
	Version string
	Now     func() time.Time
	// NodeTLS replaces the pinned TLS configuration of the node (tests).
	NodeTLS *tls.Config
}

// StateRestoreResult says what RestoreState did.
type StateRestoreResult struct {
	// Backups is the listing of FromNode without a Snapshot.
	Backups []hostbackup.StateBackup
	// CurrentHost is the UUID of the host's database before the restore ("" when there was none).
	CurrentHost string
	Manifest    api.StateManifest
	// Replaced are the directories that hold the files the restore replaced.
	Replaced []string
	// Reference is the directory with jailopsd.yaml and the host specifications of the bundle, which are not applied.
	Reference string
}

// restore entries: what is replaced in data_dir, and the bundle paths that are put there.
var (
	stateDataEntries = []string{"jailops.db", "jailops.db-wal", "jailops.db-shm", "seal.key", "secrets.key", "tls"}
	stateRequired    = []string{"jailops.db", "seal.key", "secrets.key"}
	// stateRecordFiles are the records of state_dir that are files; the others are directories
	stateRecordFiles = []string{"migrated-forwards.json", "host-dir-lost.json"}
)

// restoreChown and restoreEuid are replaced by the tests of the owner.
var (
	restoreChown  = os.Lchown
	restoreEuid   = os.Geteuid
	restoreRename = os.Rename // the renames of the swap; a test makes one fail
)

// RestoreState restores the state of the host from a bundle (see the comment at the top of the file).
func RestoreState(ctx context.Context, o StateRestoreOptions) (res StateRestoreResult, err error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	cfg := o.Config
	if (o.Dir == "") == !o.FromNode {
		return res, api.Errorf(api.CodeInvalid, "name a bundle directory or -from-node, not both")
	}
	dataOwner, err := ownerOf(cfg.DataDir)
	if err != nil {
		return res, api.Errorf(api.CodeInvalid, "data_dir: %v", err).WithHint("install the packages and run jailops-setup first")
	}
	stateOwner, err := ownerOf(cfg.StateDir)
	if err != nil {
		return res, api.Errorf(api.CodeInvalid, "state_dir: %v", err).WithHint("install the packages and run jailops-setup first")
	}
	if euid := restoreEuid(); euid != 0 && (dataOwner.uid != euid || stateOwner.uid != euid) {
		return res, api.Errorf(api.CodeForbidden, "%s and %s belong to uid %d and %d: run this as root or as the daemon's user", cfg.DataDir, cfg.StateDir, dataOwner.uid, stateOwner.uid)
	}
	unlock, err := lockState(cfg.StateDir, stateOwner)
	if err != nil {
		return res, err
	}
	defer unlock()
	res.CurrentHost = store.HostUUIDOf(ctx, filepath.Join(cfg.DataDir, "jailops.db"))

	src := o.Dir
	if o.FromNode {
		dir, backups, cleanup, err := fetchStateBundle(ctx, cfg, o)
		if cleanup != nil {
			defer cleanup()
		}
		if err != nil || dir == "" {
			res.Backups = backups
			return res, err
		}
		src = dir
	}
	// every file of the bundle is opened below its root: no path of the manifest leads out of it
	bundle, err := os.OpenRoot(src)
	if err != nil {
		return res, api.Errorf(api.CodeInvalid, "%s is not a state bundle: %v", src, err)
	}
	defer bundle.Close()
	m, err := readStateManifest(bundle, src, o.Version)
	if err != nil {
		return res, err
	}
	res.Manifest = m
	if !o.Replace {
		if used := objectsInUse(cfg.StateDir); len(used) > 0 {
			return res, api.Errorf(api.CodePreconditionFailed, "this host has state of its own (%s): the restore would replace it", strings.Join(used, ", ")).
				WithHint("add -replace to restore over it; the replaced files are kept")
		}
	}

	// The directories this run makes are new ones, and only they are removed again: a restore never writes into or
	// removes a directory an earlier one left (two runs in one second, a crashed run's stage). The stages are hidden
	// directories on the filesystems of the files they replace.
	stamp := o.Now().UTC().Format("20060102T150405Z")
	dataStage, err := os.MkdirTemp(cfg.DataDir, ".state-restore-")
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(dataStage)
	stateStage, err := os.MkdirTemp(cfg.StateDir, ".state-restore-")
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(stateStage)
	refDir, err := freshDir(cfg.DataDir, "restored-"+stamp)
	if err != nil {
		return res, err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(refDir)
		}
	}()
	for _, f := range m.Files {
		dst := stagedPath(f.Path, dataStage, stateStage, refDir)
		if err := copyChecked(bundle, dst, f); err != nil {
			return res, api.Errorf(api.CodeInvalid, "the bundle does not match its manifest: %v", err).WithHint("nothing was changed; take the bundle again")
		}
	}
	if err := checkBundleDatabase(ctx, filepath.Join(dataStage, "jailops.db"), m.Schema); err != nil {
		return res, err
	}
	if err := keepBackupCredentials(cfg, dataStage); err != nil {
		return res, err
	}
	// the files get the owner of the directory they are in and the modes the daemon keeps
	if err := settle(dataStage, dataOwner); err != nil {
		return res, err
	}
	if err := settle(stateStage, stateOwner); err != nil {
		return res, err
	}
	if err := settle(refDir, dataOwner); err != nil {
		return res, err
	}

	var sw swap
	defer func() {
		if err != nil {
			sw.undo()
		}
	}()
	dataEntries := append([]string(nil), stateDataEntries...)
	if old, _ := filepath.Glob(filepath.Join(cfg.DataDir, "jailops.db.before-schema-*")); len(old) > 0 {
		// the copies the replaced database left before its migrations would keep the restored one from making its own
		for _, p := range old {
			dataEntries = append(dataEntries, filepath.Base(p))
		}
	}
	replacedData, err := sw.replace(cfg.DataDir, dataStage, "replaced-"+stamp, dataEntries)
	if err != nil {
		return res, err
	}
	// the objects directory is swapped whole, not written object by object: the one place besides state.Apply that
	// changes it (internal/state/apply_static_test.go says why)
	replacedState, err := sw.replace(cfg.StateDir, stateStage, "replaced-"+stamp, stateRecords)
	if err != nil {
		return res, err
	}
	for _, d := range []string{replacedData, replacedState} {
		if d != "" {
			res.Replaced = append(res.Replaced, d)
		}
	}
	if ents, _ := os.ReadDir(refDir); len(ents) == 0 {
		_ = os.Remove(refDir)
	} else {
		res.Reference = refDir
	}
	return res, nil
}

// fetchStateBundle takes the bundle of o.Snapshot from the node into a private directory below data_dir and returns it
// with the function that removes it again (it holds the host's keys in clear). Without a snapshot it lists the state
// backups and returns no directory.
func fetchStateBundle(ctx context.Context, cfg Config, o StateRestoreOptions) (string, []hostbackup.StateBackup, func(), error) {
	if cfg.Backup == nil {
		return "", nil, nil, api.Errorf(api.CodeInvalid, "jailopsd.yaml has no backup section: the node and the key are named there")
	}
	hc := hostbackupConfig(cfg.Backup, "", nil, nil)
	if o.NodeTLS != nil {
		hc.Node.TLS = o.NodeTLS
	}
	r, k, err := hostbackup.OpenStateRepository(ctx, hc)
	if err != nil {
		return "", nil, nil, err
	}
	defer r.Close()
	if o.Snapshot == "" {
		list, err := hostbackup.StateBackups(ctx, r, k)
		return "", list, nil, err
	}
	dir, err := os.MkdirTemp(cfg.DataDir, ".state-fetch-")
	if err != nil {
		return "", nil, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	if _, err := hostbackup.ExtractState(ctx, r, k, o.Snapshot, dir); err != nil {
		return "", nil, cleanup, err
	}
	return dir, nil, cleanup, nil
}

// readStateManifest reads and checks manifest.json of a bundle directory: a format this binary knows, a release that is
// not newer than this binary, the files the restore needs and only paths it knows where to put.
func readStateManifest(bundle *os.Root, dir, version string) (api.StateManifest, error) {
	var m api.StateManifest
	f, _, err := openInBundle(bundle, stateManifestName)
	if err != nil {
		return m, api.Errorf(api.CodeInvalid, "%s is not a state bundle: %v", dir, err)
	}
	raw, err := io.ReadAll(io.LimitReader(f, 16<<20))
	f.Close()
	if err != nil {
		return m, api.Errorf(api.CodeInvalid, "%s is not a state bundle: %v", dir, err)
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, api.Errorf(api.CodeInvalid, "%s: %v", stateManifestName, err)
	}
	switch {
	case m.Format > stateBundleFormat:
		return m, api.Errorf(api.CodeVersionSkew, "the bundle has format %d, this release reads format %d", m.Format, stateBundleFormat).
			WithHint("install the release that wrote it (" + m.Release + ") or a newer one")
	case m.Format != stateBundleFormat:
		return m, api.Errorf(api.CodeInvalid, "%s: format %d is not a state bundle", stateManifestName, m.Format)
	}
	if m.Schema < 1 {
		return m, api.Errorf(api.CodeInvalid, "%s names no schema of the database", stateManifestName)
	}
	if b, ok := priv.ReleaseNumber(m.Release); ok {
		if v, ok := priv.ReleaseNumber(version); ok && b > v {
			return m, api.Errorf(api.CodeVersionSkew, "the bundle was written by release %s, this is %s", m.Release, version).
				WithHint("install release " + m.Release + " or newer first: an older release cannot read the state of a newer one")
		}
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		if !restorablePath(f.Path) || seen[f.Path] {
			return m, api.Errorf(api.CodeInvalid, "%s lists %q, which is no file of a state bundle", stateManifestName, f.Path)
		}
		if len(f.SHA256) != sha256.Size*2 || f.Size < 0 {
			return m, api.Errorf(api.CodeInvalid, "%s: %q has no valid size and sha256", stateManifestName, f.Path)
		}
		seen[f.Path] = true
	}
	for _, need := range stateRequired {
		if !seen[need] {
			return m, api.Errorf(api.CodeInvalid, "the bundle has no %s", need)
		}
	}
	return m, nil
}

// restorablePath reports whether a path of a manifest is one the bundle writes: the database and the keys, tls/, the
// records of state_dir below state/, and the reference files.
func restorablePath(p string) bool {
	if p == "" || path.Clean(p) != p || !filepath.IsLocal(filepath.FromSlash(p)) || strings.HasPrefix(p, "/") {
		return false
	}
	switch p {
	case "jailops.db", "seal.key", "secrets.key", "jailopsd.yaml":
		return true
	}
	first, rest, ok := strings.Cut(p, "/")
	if !ok {
		return false
	}
	switch first {
	case "tls", stateHostSpecPrefix:
		return true
	case stateObjectsPrefix:
		// a directory record needs a path below it, a file record is named exactly: neither replaces the other
		rec, below, isDir := strings.Cut(rest, "/")
		return slices.Contains(stateRecords, rec) && slices.Contains(stateRecordFiles, rec) != isDir && (!isDir || below != "")
	}
	return false
}

// stagedPath is where a file of the bundle is staged: below the stage of data_dir, of state_dir, or in the directory
// of the reference files.
func stagedPath(p, dataStage, stateStage, refDir string) string {
	if rest, ok := strings.CutPrefix(p, stateObjectsPrefix+"/"); ok {
		return filepath.Join(stateStage, filepath.FromSlash(rest))
	}
	if p == "jailopsd.yaml" || strings.HasPrefix(p, stateHostSpecPrefix+"/") {
		return filepath.Join(refDir, filepath.FromSlash(p))
	}
	return filepath.Join(dataStage, filepath.FromSlash(p))
}

// openInBundle opens the regular file p (a slash path of the manifest) below the root of the bundle. No component of p
// may be a symbolic link, not even one that stays inside the bundle: the root keeps every open inside it, and the Lstat
// of each component refuses a link before the open, which must then find the file it checked.
func openInBundle(bundle *os.Root, p string) (*os.File, fs.FileInfo, error) {
	parts := strings.Split(p, "/")
	var leaf fs.FileInfo
	for i := range parts {
		st, err := bundle.Lstat(filepath.Join(parts[:i+1]...))
		if err != nil {
			return nil, nil, err
		}
		if last := i == len(parts)-1; (last && !st.Mode().IsRegular()) || (!last && !st.IsDir()) {
			return nil, nil, fmt.Errorf("%s is not a regular file of the bundle (a link or another kind of file is on its path)", p)
		}
		leaf = st
	}
	f, err := bundle.Open(filepath.FromSlash(p))
	if err != nil {
		return nil, nil, err
	}
	if st, err := f.Stat(); err != nil || !os.SameFile(st, leaf) {
		f.Close()
		return nil, nil, fmt.Errorf("%s changed while it was read", p)
	}
	return f, leaf, nil
}

// copyChecked copies a regular file of the bundle and checks its size and sha256 against the manifest.
func copyChecked(bundle *os.Root, dst string, f api.StateFile) error {
	in, _, err := openInBundle(bundle, f.Path)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if sum := hex.EncodeToString(h.Sum(nil)); n != f.Size || !strings.EqualFold(sum, f.SHA256) {
		return fmt.Errorf("%s has %d bytes and sha256 %s, the manifest says %d and %s", f.Path, n, sum, f.Size, f.SHA256)
	}
	return nil
}

// checkBundleDatabase opens the staged database copy read-only: it must be whole, of the schema the manifest names,
// and not newer than this binary. The migrations forward run at the next start of the daemon.
func checkBundleDatabase(ctx context.Context, path string, schema int) error {
	v, problems, err := store.OpenReadOnlyCheck(ctx, path)
	if err != nil {
		return api.Errorf(api.CodeInvalid, "the database of the bundle cannot be read: %v", err)
	}
	if len(problems) > 0 {
		return api.Errorf(api.CodeInvalid, "the database of the bundle is damaged: %s", strings.Join(problems, "; "))
	}
	if v < 1 {
		return api.Errorf(api.CodeInvalid, "the database of the bundle has no schema: it is no database of a host")
	}
	if v > store.SchemaVersion() {
		return api.Errorf(api.CodeVersionSkew, "the database of the bundle has schema %d, this release knows up to %d", v, store.SchemaVersion()).
			WithHint("install the release that wrote it or a newer one; nothing was changed")
	}
	if v != schema {
		return api.Errorf(api.CodeInvalid, "the database of the bundle has schema %d, its manifest says %d", v, schema)
	}
	return nil
}

type owner struct{ uid, gid int }

func ownerOf(dir string) (owner, error) {
	st, err := os.Stat(dir)
	if err != nil {
		return owner{}, err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !st.IsDir() || !ok {
		return owner{}, fmt.Errorf("%s is not a directory", dir)
	}
	return owner{uid: int(sys.Uid), gid: int(sys.Gid)}, nil
}

// settle gives everything below dir the owner and the modes the daemon keeps: directories 0750, files 0600.
func settle(dir string, o owner) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		mode := fs.FileMode(0o600)
		if d.IsDir() {
			mode = 0o750
			if p == dir {
				mode = 0o700 // the stage itself is never seen by the daemon; the reference directory stays private
			}
		}
		if err := os.Chmod(p, mode); err != nil {
			return err
		}
		if restoreEuid() == 0 {
			return restoreChown(p, o.uid, o.gid)
		}
		return nil
	})
}

// lockState takes the lock of state_dir that a running daemon holds. A lock file it has to create gets the owner of
// state_dir, so the daemon can open it at its next start.
func lockState(stateDir string, o owner) (func(), error) {
	p := filepath.Join(stateDir, ".lock")
	f, err := os.OpenFile(p, os.O_RDONLY, 0)
	if errors.Is(err, fs.ErrNotExist) {
		if f, err = os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o600); err == nil && restoreEuid() == 0 {
			err = restoreChown(p, o.uid, o.gid)
		}
	}
	if err != nil {
		if f != nil {
			f.Close()
		}
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, api.Errorf(api.CodeBusy, "jailopsd is running (it holds %s): the restore replaces its database and keys", p).
				WithHint("stop it first: service jailopsd stop")
		}
		return nil, err
	}
	return func() {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		f.Close()
	}, nil
}

// objectsInUse names the kinds of the objects in state_dir besides the one storage every host makes at its first
// start: a host that has them is in use, and a restore would replace its state.
func objectsInUse(stateDir string) []string {
	kinds, _ := os.ReadDir(filepath.Join(stateDir, "objects"))
	var used []string
	for _, k := range kinds {
		if !k.IsDir() {
			continue
		}
		files, _ := os.ReadDir(filepath.Join(stateDir, "objects", k.Name()))
		n := 0
		for _, f := range files {
			if strings.HasSuffix(f.Name(), ".json") {
				n++
			}
		}
		if k.Name() == string(api.KindStorage) {
			n-- // the default storage
		}
		if n > 0 {
			used = append(used, fmt.Sprintf("%d %s", n, k.Name()))
		}
	}
	return used
}

// swap moves the entries of a directory aside and the staged ones into place, and can put everything back.
type swap struct {
	done []struct{ from, to string }
	made []string // the aside directories it made
}

func (s *swap) rename(from, to string) error {
	if err := restoreRename(from, to); err != nil {
		return err
	}
	s.done = append(s.done, struct{ from, to string }{from, to})
	return nil
}

// replace moves each entry of dir that exists to a new directory named after aside (made on first use, never one that
// exists) and the staged entry of the same name, if there is one, into dir. It returns the aside directory, "" when
// nothing was moved aside.
func (s *swap) replace(dir, stage, aside string, entries []string) (string, error) {
	made := ""
	for _, name := range entries {
		live := filepath.Join(dir, name)
		if _, err := os.Lstat(live); err == nil {
			if made == "" {
				if made, err = freshDir(dir, aside); err != nil {
					return "", err
				}
				s.made = append(s.made, made)
			}
			if err := s.rename(live, filepath.Join(made, name)); err != nil {
				return made, fmt.Errorf("moving %s aside: %w", live, err)
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return made, err
		}
		staged := filepath.Join(stage, name)
		if _, err := os.Lstat(staged); err == nil {
			if err := s.rename(staged, live); err != nil {
				return made, fmt.Errorf("putting %s in place: %w", live, err)
			}
		}
	}
	return made, nil
}

// freshDir makes a new directory parent/base, or base-2, base-3 and so on when the name is taken: a restore never
// writes into a directory it did not make.
func freshDir(parent, base string) (string, error) {
	for i := 1; i <= 100; i++ {
		p := filepath.Join(parent, base)
		if i > 1 {
			p = fmt.Sprintf("%s-%d", p, i)
		}
		err := os.Mkdir(p, 0o700)
		if err == nil {
			return p, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
	}
	return "", fmt.Errorf("%s: no free name for %s", parent, base)
}

// keepBackupCredentials copies this host's backup credentials that the configuration keeps in data_dir/tls into the
// staged tls/, which replaces it whole: they are never in a bundle (the host key, its passphrase file, the client
// certificate and key of the node), and the restored host needs them to reach its node.
func keepBackupCredentials(cfg Config, dataStage string) error {
	tlsDir := filepath.Join(cfg.DataDir, "tls")
	for _, p := range backupCredentials(cfg.Backup) {
		rel, err := filepath.Rel(tlsDir, filepath.Clean(p))
		if p == "" || err != nil || !filepath.IsLocal(rel) {
			continue
		}
		raw, err := os.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		dst := filepath.Join(dataStage, "tls", rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(dst, raw, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// undo reverses the renames, newest first.
func (s *swap) undo() {
	for i := len(s.done) - 1; i >= 0; i-- {
		_ = os.Rename(s.done[i].to, s.done[i].from)
	}
	for _, d := range s.made {
		_ = os.Remove(d) // empty again
	}
	s.done, s.made = nil, nil
}
