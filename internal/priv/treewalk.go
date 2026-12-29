package priv

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"
	"jailops.net/jailops/internal/jailaudit"
)

// A tree a jail or its tenant writes (a jail's root, a volume) changes while the helper walks it, and the walk is
// root's. walkTree walks such a tree with three rules:
//
//   - Every directory is opened relative to the open directory above it (openat), never through a link (O_NOFOLLOW),
//     and without waiting (O_DIRECTORY|O_NONBLOCK): a FIFO swapped in for a directory fails the open with ENOTDIR
//     instead of holding the request until a writer comes, which nobody may ever do. The opened directory must be
//     the one that was looked at (fstat).
//   - A directory is read walkChunk entries at a time, so a directory of millions of names never sits in memory
//     whole: the walk holds at most walkChunk names per level of depth, and maxWalkDepth bounds the levels (a deeper
//     directory is passed to fn with errWalkDeep and not entered).
//   - The walk ends when ctx ends; no step of it waits on anything a jail controls, so it ends in time.

const (
	walkChunk    = 256
	maxWalkDepth = jailaudit.MaxWalkDepth
)

// dirOpenFlags open a directory of a tree a jail writes through an os.Root: not a link as the last component (os.Root
// follows none on the way) and never waiting, as openDirAt.
const dirOpenFlags = os.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_NONBLOCK

// errWalkDeep is passed to fn for a directory deeper than maxWalkDepth, which the walk does not enter.
var errWalkDeep = errors.New("directories nested too deep")

// treeEntry is an entry of a walked tree, as lstat saw it.
type treeEntry struct {
	rel      string // relative to the walk's root; "." is the start
	name     string
	mode     fs.FileMode
	dev, ino uint64
	uid, gid uint32
	dir      int // the open directory that holds the entry (for readlinkat) while fn runs; -1 when there is none
}

// walkTree walks the tree below root from start (a path relative to root, "." for root itself), reached from root one
// plain directory at a time. fn is called for start and for every entry below it; err is set when the entry could not
// be looked at or, for a directory, when it could not be opened or read (fn's answer then decides whether the walk goes
// on). fn returns fs.SkipDir to leave a directory out, fs.SkipAll to end the walk without an error, or another error
// to end it with that error. A start that does not exist is passed to fn with an error that wraps fs.ErrNotExist.
func walkTree(ctx context.Context, root, start string, fn func(e *treeEntry, err error) error) error {
	err := walkTreeFrom(ctx, root, start, fn)
	if err == fs.SkipAll || err == fs.SkipDir {
		return nil
	}
	return err
}

func walkTreeFrom(ctx context.Context, root, start string, fn func(e *treeEntry, err error) error) error {
	top, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return &fs.PathError{Op: "open", Path: root, Err: err}
	}
	dir, name := top, "."
	if start = path.Clean(start); start != "." {
		parts := strings.Split(start, "/")
		for _, p := range parts[:len(parts)-1] {
			fd, err := openDirAt(dir, p)
			unix.Close(dir)
			if err != nil {
				return fn(&treeEntry{rel: start, name: path.Base(start), dir: -1}, &fs.PathError{Op: "open", Path: start, Err: err})
			}
			dir = fd
		}
		name = parts[len(parts)-1]
	}
	defer unix.Close(dir)
	e, err := lstatAt(dir, name, start)
	if err != nil {
		return fn(e, err)
	}
	if err := fn(e, nil); err != nil || !e.mode.IsDir() {
		return err
	}
	return walkTreeDir(ctx, dir, e, 1, fn)
}

// walkTreeDir walks the directory e, held by the open directory parent.
func walkTreeDir(ctx context.Context, parent int, e *treeEntry, depth int, fn func(*treeEntry, error) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > maxWalkDepth {
		// fn decides: the checks that must see everything end there, the audit leaves the directory out and walks on
		if r := fn(e, errWalkDeep); r != fs.SkipDir {
			return r
		}
		return nil
	}
	fd, err := openDirAt(parent, e.name)
	if err == nil {
		var st unix.Stat_t
		if err = unix.Fstat(fd, &st); err == nil && (uint64(st.Dev) != e.dev || uint64(st.Ino) != e.ino || st.Mode&unix.S_IFMT != unix.S_IFDIR) { //nolint:unconvert // the type of Dev differs between systems
			err = errors.New("the directory changed while it was read")
		}
		if err != nil {
			unix.Close(fd)
		}
	}
	if err != nil {
		if r := fn(e, &fs.PathError{Op: "open", Path: e.rel, Err: err}); r != fs.SkipDir {
			return r
		}
		return nil
	}
	d := os.NewFile(uintptr(fd), e.rel)
	defer d.Close()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		names, rerr := d.Readdirnames(walkChunk)
		for _, n := range names {
			c, err := lstatAt(fd, n, path.Join(e.rel, n))
			if err != nil {
				if r := fn(c, err); r != nil && r != fs.SkipDir {
					return r
				}
				continue
			}
			switch r := fn(c, nil); {
			case r == fs.SkipDir:
			case r != nil:
				return r
			case c.mode.IsDir():
				if err := walkTreeDir(ctx, fd, c, depth+1, fn); err != nil {
					return err
				}
			}
		}
		if errors.Is(rerr, io.EOF) {
			return nil
		}
		if rerr != nil {
			if r := fn(e, &fs.PathError{Op: "readdir", Path: e.rel, Err: rerr}); r != nil && r != fs.SkipDir {
				return r
			}
			return nil
		}
	}
}

// openDirAt opens the directory name of the open directory dir for reading, without following a link and without
// waiting on what is there instead (a FIFO, a device): ENOTDIR.
func openDirAt(dir int, name string) (int, error) {
	for {
		fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

// lstatAt looks at name in the open directory dir without following it.
func lstatAt(dir int, name, rel string) (*treeEntry, error) {
	e := &treeEntry{rel: rel, name: name, dir: dir}
	var st unix.Stat_t
	if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return e, &fs.PathError{Op: "lstat", Path: rel, Err: err}
	}
	e.mode, e.dev, e.ino, e.uid, e.gid = unixMode(uint32(st.Mode)), uint64(st.Dev), uint64(st.Ino), st.Uid, st.Gid //nolint:unconvert // the types differ between systems
	return e, nil
}

// unixMode is the fs.FileMode of a stat mode.
func unixMode(m uint32) fs.FileMode {
	mode := fs.FileMode(m & 0o777)
	switch m & unix.S_IFMT {
	case unix.S_IFDIR:
		mode |= fs.ModeDir
	case unix.S_IFLNK:
		mode |= fs.ModeSymlink
	case unix.S_IFIFO:
		mode |= fs.ModeNamedPipe
	case unix.S_IFSOCK:
		mode |= fs.ModeSocket
	case unix.S_IFCHR:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case unix.S_IFBLK:
		mode |= fs.ModeDevice
	}
	if m&unix.S_ISUID != 0 {
		mode |= fs.ModeSetuid
	}
	if m&unix.S_ISGID != 0 {
		mode |= fs.ModeSetgid
	}
	if m&unix.S_ISVTX != 0 {
		mode |= fs.ModeSticky
	}
	return mode
}

// readlinkAt is the target of the symbolic link e.
func readlinkAt(e *treeEntry) (string, error) {
	if e.dir < 0 {
		return "", errors.New("no directory")
	}
	buf := make([]byte, 4096)
	n, err := unix.Readlinkat(e.dir, e.name, buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}
