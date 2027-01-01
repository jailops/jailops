package catalog

import (
	"bytes"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// writeRecorder is a file that records which bytes were written: a block that was seeked over stays a hole.
type writeRecorder struct {
	data    []byte
	off     int64
	written int64
}

func (w *writeRecorder) Write(p []byte) (int, error) {
	if end := w.off + int64(len(p)); end > int64(len(w.data)) {
		w.data = append(w.data, make([]byte, end-int64(len(w.data)))...)
	}
	copy(w.data[w.off:], p)
	w.off += int64(len(p))
	w.written += int64(len(p))
	return len(p), nil
}

func (w *writeRecorder) Seek(off int64, whence int) (int64, error) {
	if whence != io.SeekCurrent {
		panic("only relative seeks")
	}
	w.off += off
	return w.off, nil
}

func (w *writeRecorder) Truncate(n int64) error {
	if n > int64(len(w.data)) {
		w.data = append(w.data, make([]byte, n-int64(len(w.data)))...)
	}
	w.data = w.data[:n]
	return nil
}

func sparseContent() []byte {
	var b bytes.Buffer
	b.Write(bytes.Repeat([]byte{1}, 4096))      // data
	b.Write(make([]byte, 5*sparseBlock))        // a hole
	b.Write([]byte("tail of the middle block")) // data inside a block
	b.Write(make([]byte, 3*sparseBlock+17))     // a hole at the end, not block-aligned
	return b.Bytes()
}

// A restore writes a sparse file sparse: zero blocks are seeked over, never written, so that a file that cost nothing in
// the backup does not need its full length of disk (a jail with large sparse files restores into its own quota).
func TestRestoreSkipsZeroBlocks(t *testing.T) {
	content := sparseContent()
	w := &writeRecorder{}
	h := sha256.New()
	n, err := copySparse(w, bytes.NewReader(content), h)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(len(content)) || !bytes.Equal(w.data, content) {
		t.Fatalf("restored %d bytes, the content differs: %v", n, !bytes.Equal(w.data, content))
	}
	if sum := sha256.Sum256(content); !bytes.Equal(h.Sum(nil), sum[:]) {
		t.Fatal("the hash does not cover the zeros")
	}
	if w.written > 2*sparseBlock {
		t.Fatalf("%d of %d bytes written: the zero blocks were written", w.written, len(content))
	}
}

func TestLocalSinkWritesSparseFilesWithTheirLength(t *testing.T) {
	content := sparseContent()
	dest := t.TempDir()
	sum := sha256.Sum256(content)
	if err := LocalSink(dest, nil).WriteFile("s", uint64(len(content)), &sum, bytes.NewReader(content)); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "s"))
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("%v: %d bytes, want %d", err, len(got), len(content))
	}
	allZero := make([]byte, 2*sparseBlock+5)
	sum = sha256.Sum256(allZero)
	if err := LocalSink(dest, nil).WriteFile("z", uint64(len(allZero)), &sum, bytes.NewReader(allZero)); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dest, "z")); err != nil || fi.Size() != int64(len(allZero)) {
		t.Fatalf("a file of zeros: %v %v", fi.Size(), err)
	}
	wrong := sha256.Sum256([]byte("other"))
	if err := LocalSink(dest, nil).WriteFile("w", uint64(len(allZero)), &wrong, bytes.NewReader(allZero)); err == nil {
		t.Fatal("zeros that do not match the recorded hash accepted")
	}
}
