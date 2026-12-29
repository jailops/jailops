package priv

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"jailops.net/jailops/internal/jailaudit"
)

// release opens every FIFO below dir for writing, so that an open that waits on one (the defect) returns and the test
// can end.
func release(dir string) {
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type()&fs.ModeNamedPipe != 0 {
			if f, err := os.OpenFile(p, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
				f.Close()
			}
		}
		return nil
	})
}

// A directory a jail swaps for a FIFO between the look and the open fails the open; the walk goes on and ends.
func TestWalkTreeNeverWaitsOnAFIFO(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"a/inner", "b"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	os.WriteFile(filepath.Join(root, "b", "f"), []byte("x"), 0o644)
	var seen []string
	done := make(chan error, 1)
	go func() {
		done <- walkTree(context.Background(), root, ".", func(e *treeEntry, err error) error {
			if e.rel == "a" && err == nil {
				// the jail, between the helper's look at a and its open: a is a FIFO now
				os.RemoveAll(filepath.Join(root, "a"))
				if err := syscall.Mkfifo(filepath.Join(root, "a"), 0o644); err != nil {
					return err
				}
			}
			seen = append(seen, fmt.Sprintf("%s:%v", e.rel, err != nil))
			return nil
		})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		release(root)
		t.Fatal("the walk waits on a FIFO that was a directory")
	}
	got := strings.Join(seen, " ")
	if !strings.Contains(got, "a:true") || !strings.Contains(got, "b/f:false") {
		t.Errorf("the walk: %s", got)
	}
}

// A directory of many entries is read a chunk at a time: what the walk holds does not grow with the directory.
func TestWalkTreeHoldsAChunkOfADirectory(t *testing.T) {
	if testing.Short() {
		t.Skip("makes 10000 files")
	}
	root := t.TempDir()
	big := filepath.Join(root, "big")
	os.Mkdir(big, 0o755)
	const n = 10000
	for i := 0; i < n; i++ {
		f, err := os.Create(filepath.Join(big, fmt.Sprintf("a-file-with-a-name-of-some-length-%06d", i)))
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	var ms runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms)
	before := ms.HeapAlloc
	var held uint64
	count := 0
	err := walkTree(context.Background(), root, ".", func(e *treeEntry, err error) error {
		if count++; count == n/2 {
			runtime.GC()
			runtime.ReadMemStats(&ms)
			if ms.HeapAlloc > before {
				held = ms.HeapAlloc - before
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if count != n+2 {
		t.Errorf("walked %d entries", count)
	}
	// the whole directory would be about 2 MiB (a name and its entry for each of the 10000 files)
	if held > 256<<10 {
		t.Errorf("the walk held %d KiB in the middle of a directory of %d entries", held>>10, n)
	}
}

// The other opens of a directory in a jail's tree go through an os.Root with dirOpenFlags (a copy, the audit's look at
// the repository directories): a FIFO there fails the open at once.
func TestDirOpenFlagsNeverWaitOnAFIFO(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "d"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	done := make(chan error, 1)
	go func() {
		f, err := r.OpenFile("d", dirOpenFlags, 0)
		if err == nil {
			f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO opened as a directory")
		}
	case <-time.After(5 * time.Second):
		release(dir)
		t.Fatal("the open waits on a FIFO")
	}
}

// A tree deeper than maxWalkDepth ends the walk of the checks that must see everything (fn passes the error on), and the
// audit walks on past it: one deep directory does not hide the rest of the root.
func TestWalkTreeDepthIsBounded(t *testing.T) {
	root := t.TempDir()
	// eight deep directories: whatever order the directory lists its names in, the walk meets one before the file below
	// at least seven times in eight
	for k := 0; k < 8; k++ {
		p := filepath.Join(root, fmt.Sprintf("d%d", k))
		for i := 0; i < maxWalkDepth+1; i++ {
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Skipf("cannot nest %d directories here: %v", maxWalkDepth+1, err)
			}
			p = filepath.Join(p, "d")
		}
	}
	// beside the deep directories: a set-user-ID file the audit must still list
	os.Mkdir(filepath.Join(root, "z"), 0o755)
	os.WriteFile(filepath.Join(root, "z", "suid"), []byte("x"), 0o755)
	if err := os.Chmod(filepath.Join(root, "z", "suid"), 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	err := walkTree(context.Background(), root, ".", func(_ *treeEntry, err error) error { return err })
	if !errors.Is(err, errWalkDeep) {
		t.Errorf("a tree deeper than %d: %v", maxWalkDepth, err)
	}
	var f jailaudit.Facts
	if err := walkRoot(context.Background(), root, nil, nil, &f); err != nil || !f.SetIDCut {
		t.Errorf("the audit's walk of it: %v, cut %v", err, f.SetIDCut)
	}
	if !slices.Contains(f.SetID, "/z/suid") {
		t.Errorf("the set-user-ID file beside the deep directory is not listed: %v", f.SetID)
	}
	if err := verifyRootLinks(context.Background(), root); err == nil {
		t.Error("the check of the links of a root passed a tree it could not walk whole")
	}
}

// The repository directory a pkg command names is read without waiting: a FIFO in its place fails the read at once.
func TestRepoDirNeverWaitsOnAFIFO(t *testing.T) {
	e := newEnv(t)
	dir := filepath.Join(e.cfg.MountBase, "repos")
	if err := syscall.Mkfifo(dir, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := e.local.readRepoDir(dir)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO was read as the repository directory")
		}
	case <-time.After(5 * time.Second):
		release(e.cfg.MountBase)
		t.Fatal("the read of the repository directory waits on a FIFO")
	}
}
