package priv

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
)

// A jail's fstab is read by mount(8) on the host, and the host resolves symbolic links in it. The checks of
// checkFstab are on the text; these are on the file system: no component below the root a path belongs to may be a
// symbolic link, or a jail's root user could redirect a mount point or a source onto the host by replacing a
// directory of its own tree with a link. They run when a file is written and again when the jail is started, which
// is when the jail is stopped and nothing of it can change the tree except another jail that shares it.

// evalPrefix resolves symbolic links in the longest existing prefix of p and appends the rest unresolved.
func evalPrefix(p string) (string, error) {
	cur, rest := filepath.Clean(p), ""
	for {
		r, err := filepath.EvalSymlinks(cur)
		if err == nil {
			return filepath.Join(r, rest), nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", err
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

// plainBelow requires that p, which lies below root, reaches the same place with and without resolving symbolic
// links below root. Links above root (the root's own path) are the operator's business.
func plainBelow(root, p string) error {
	realRoot, err := evalPrefix(root)
	if err != nil {
		return forbidden("cannot resolve %q: %v", root, err)
	}
	real, err := evalPrefix(p)
	if err != nil {
		return forbidden("cannot resolve %q: %v", p, err)
	}
	rel, err := filepath.Rel(root, p)
	if err != nil || strings.HasPrefix(rel, "..") {
		return forbidden("%q is outside %q", p, root)
	}
	if real != filepath.Join(realRoot, rel) {
		return forbidden("%q resolves through a symbolic link to %q; mount points and sources may not contain links", p, real)
	}
	return nil
}

// longestWithin is the longest of dirs that p lies in or below ("" when none): nested directories (two storage mounts,
// two admin-host-mount lines) hold a path to the innermost one, whatever their order.
func longestWithin(dirs []string, p string) string {
	best := ""
	for _, d := range dirs {
		if within(d, p) && len(d) > len(best) {
			best = d
		}
	}
	return best
}

// fstabRoot is the directory a path of an fstab is held to: the storage mount it lies in, or for a source the
// directory of admin-host-mount it lies below ("" when none).
func (c Config) fstabRoot(p string, source bool) string {
	if m := longestWithin(c.reg.mounts(), p); m != "" || !source {
		return m
	}
	return longestWithin(c.Admin.HostMountRoots, p)
}

// plainPath is where p, which lies below root, is when nothing below root is a symbolic link: root resolved (its links
// are the operator's), the rest as it is written. It is what the kernel records for a mount whose paths had no link
// below their roots.
func plainPath(root, p string) (string, error) {
	real, err := evalPrefix(root)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return "", err
	}
	return filepath.Join(real, rel), nil
}

// checkFstabLanded runs in the prestart hook, once jail(8) has mounted the jail's fstab and before it makes the jail.
// mount(8) resolved every path of the fstab with every link in it at that moment, after the helper checked them
// (checkFstabPaths): a directory of a source that another jail writes to (a shared host directory, a volume), or of a
// mount point, swapped for a link in between, would carry the mount to another directory of the host. The kernel
// records where a mount came from and where it landed, so every line, of every type, must be in the host's mount table
// exactly as the fstab names it. A mount on the line's mount point from anywhere else, and a mount of the line that
// landed where its mount point leads now, are unmounted by their file system ID (which resolves no path), and the
// start fails: jail(8) unmounts the rest.
func (l *Local) checkFstabLanded(ctx context.Context, jn JailName) error {
	conf, ok := l.confFileFor(jn.Internal())
	if !ok {
		return nil
	}
	b, err := l.ReadFile(ctx, conf)
	if err != nil {
		return err
	}
	fp, ok := confParam(string(b), "mount.fstab")
	if !ok {
		return nil
	}
	ft, err := l.ReadFile(ctx, fp)
	if err != nil {
		return err
	}
	lines := parseFstab(string(ft))
	if len(lines) == 0 {
		return nil
	}
	table, err := mountTableReader()
	if err != nil {
		return forbidden("the host's mount table cannot be read, so the mounts of jail %s cannot be checked: %v", jn.Internal(), err)
	}
	for i, e := range lines {
		mr := l.cfg.fstabRoot(e.mp, false)
		if mr == "" {
			return forbidden("fstab line %d: %s is outside every storage root", i+1, e.mp)
		}
		mp, err := plainPath(mr, e.mp)
		if err != nil {
			return forbidden("fstab line %d: %v", i+1, err)
		}
		dev := e.dev // the kernel names a file system that is not nullfs by its type, as the fstab does
		if e.typ == "nullfs" {
			sr := l.cfg.fstabRoot(e.dev, true)
			if sr == "" {
				return forbidden("fstab line %d: %s is outside every approved directory", i+1, e.dev)
			}
			if dev, err = plainPath(sr, e.dev); err != nil {
				return forbidden("fstab line %d: %v", i+1, err)
			}
		}
		// where the mount point leads now: a mount of this line there landed through a link
		now, _ := evalPrefix(e.mp)
		found := false
		var stray []string
		for _, m := range table {
			switch {
			case m.typ != e.typ:
			case m.mp == mp && m.dev == dev:
				found = true
			case m.mp == mp && e.typ == "nullfs", m.mp == now && now != mp && m.dev == dev:
				_ = forceUnmountEntry(m)
				stray = append(stray, m.dev+" on "+m.mp)
			}
		}
		if len(stray) > 0 {
			return forbidden("fstab line %d: %s landed elsewhere than %s from %s (a link in a path): it was unmounted and jail %s is not started", i+1, strings.Join(stray, ", "), mp, dev, jn.Internal())
		}
		if !found {
			return forbidden("fstab line %d: nothing from %s is mounted on %s (a link in a path): jail %s is not started", i+1, dev, mp, jn.Internal())
		}
	}
	return nil
}

// checkFstabPaths applies the file system checks to every mount point and every nullfs source of an fstab. jailRoot
// is the jail's path (its root dataset's mountpoint), "" when the file is checked on its own, in which case a mount
// point is held to the storage mount it lies in.
func (c Config) checkFstabPaths(text, jailRoot string) error {
	for i, e := range parseFstab(text) {
		base := ""
		if jailRoot != "" {
			if !within(jailRoot, e.mp) {
				return forbidden("fstab line %d: mount point %q is outside the jail's root %s", i+1, e.mp, jailRoot)
			}
			base = jailRoot
		} else {
			base = c.fstabRoot(e.mp, false)
		}
		if base != "" {
			if err := plainBelow(base, e.mp); err != nil {
				return forbidden("fstab line %d: %v", i+1, err)
			}
		}
		if e.typ != "nullfs" {
			continue
		}
		src := c.fstabRoot(e.dev, true)
		if src == "" {
			return forbidden("fstab line %d: source %q is outside every approved directory", i+1, e.dev)
		}
		if err := plainBelow(src, e.dev); err != nil {
			return forbidden("fstab line %d: %v", i+1, err)
		}
	}
	return nil
}

type fstabEntry struct {
	dev, mp, typ, opts string
	line               string // the fields joined by single spaces
}

// parseFstab returns the well-formed lines; malformed ones are checkFstab's to refuse.
func parseFstab(text string) []fstabEntry {
	var out []fstabEntry
	for _, l := range strings.Split(text, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		f := strings.Fields(t)
		if len(f) != 6 {
			continue
		}
		out = append(out, fstabEntry{dev: f[0], mp: f[1], typ: f[2], opts: f[3], line: strings.Join(f, " ")})
	}
	return out
}

// confParam returns the unquoted value of a parameter of a jail.conf that checkJailConf accepted.
func confParam(text, key string) (string, bool) {
	for _, l := range strings.Split(text, "\n") {
		m := paramRE.FindStringSubmatch(strings.TrimLeft(l, "\t"))
		if m == nil || m[1] != key {
			continue
		}
		if v, ok := unquote(m[2]); ok {
			return v, true
		}
	}
	return "", false
}

// rawConfParam returns the value of a parameter of a jail.conf that checkJailConf accepted as it is written (a number).
func rawConfParam(text, key string) (string, bool) {
	for _, l := range strings.Split(text, "\n") {
		if m := paramRE.FindStringSubmatch(strings.TrimLeft(l, "\t")); m != nil && m[1] == key {
			return m[2], true
		}
	}
	return "", false
}
