package catalog

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func nfs4Blob(es ...nfs4Entry) []byte {
	b := make([]byte, aclHeaderSize+len(es)*aclEntrySize)
	binary.LittleEndian.PutUint32(b[0:4], aclMaxEntries)
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(es)))
	for i, e := range es {
		o := b[aclHeaderSize+i*aclEntrySize:]
		binary.LittleEndian.PutUint32(o[0:4], e.tag)
		binary.LittleEndian.PutUint32(o[4:8], e.id)
		binary.LittleEndian.PutUint32(o[8:12], e.perm)
		binary.LittleEndian.PutUint16(o[12:14], e.typ)
		binary.LittleEndian.PutUint16(o[14:16], e.flags)
	}
	return b
}

// The ACL ZFS gives a new file of mode 0644, as getfacl prints it:
//
//	owner@:rw-p--aARWcCos:-------:allow
//	group@:r-----a-R-c--s:-------:allow
//	everyone@:r-----a-R-c--s:-------:allow
func zfsTrivial0644() []nfs4Entry {
	read := uint32(aclReadData | aclReadAttributes | aclReadNamedAttrs | aclReadACL | aclSynchronize)
	owner := read | aclWriteData | aclAppendData | aclWriteAttributes | aclWriteNamedAttrs | aclWriteACL | aclWriteOwner
	return []nfs4Entry{
		{tag: aclTagUserObj, id: aclUndefinedIDValue, perm: owner, typ: aclTypeAllow},
		{tag: aclTagGroupObj, id: aclUndefinedIDValue, perm: read, typ: aclTypeAllow},
		{tag: aclTagEveryone, id: aclUndefinedIDValue, perm: read, typ: aclTypeAllow},
	}
}

func TestNFS4TrivialACLIsNotStored(t *testing.T) {
	triv := zfsTrivial0644()
	if !nfs4Trivial(nfs4Blob(triv...), 0o100644) {
		t.Fatal("the ACL the mode produces is not recognised as trivial")
	}
	if nfs4Trivial(nfs4Blob(triv...), 0o100600) {
		t.Fatal("an ACL that grants more than the mode is taken for trivial")
	}
	// setfacl -m u:nobody:rw-p--aARWcCos:-------:allow
	extra := append([]nfs4Entry{{tag: 0x02, id: 65534, perm: triv[0].perm, typ: aclTypeAllow}}, triv...)
	if nfs4Trivial(nfs4Blob(extra...), 0o100644) {
		t.Fatal("an ACL with a user entry is taken for trivial")
	}
	inherit := append([]nfs4Entry(nil), triv...)
	inherit[0].flags = 0x0001 // file_inherit
	if nfs4Trivial(nfs4Blob(inherit...), 0o40644) {
		t.Fatal("an ACL with inheritance flags is taken for trivial")
	}
	// mode 0604: everyone may read, the group may not; the trivial ACL then denies the group
	m := nfs4TrivialFromMode(0o604)
	if len(m) != 5 || m[1].typ != aclTypeDeny || m[1].tag != aclTagGroupObj || m[1].perm != aclReadData {
		t.Fatalf("trivial ACL of 0604: %+v", m)
	}
}

func TestNFS4StoredFormRoundTrips(t *testing.T) {
	es := append([]nfs4Entry{{tag: 0x02, id: 65534, perm: aclReadData, typ: aclTypeAllow}}, zfsTrivial0644()...)
	raw := make([]byte, aclStructSize)
	copy(raw, nfs4Blob(es...))
	stored, err := nfs4Compact(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != aclHeaderSize+4*aclEntrySize {
		t.Fatalf("stored %d bytes, want only the entries in use", len(stored))
	}
	back, err := nfs4Expand(stored)
	if err != nil {
		t.Fatal(err)
	}
	if len(back) != aclStructSize || binary.LittleEndian.Uint32(back[0:4]) != aclMaxEntries || !bytes.Equal(back, raw) {
		t.Fatal("the expanded ACL differs from what the kernel returned")
	}
	binary.LittleEndian.PutUint32(stored[0:4], 0) // acl_maxcnt as stored does not matter: the kernel gets 254
	if back, err = nfs4Expand(stored); err != nil || binary.LittleEndian.Uint32(back[0:4]) != aclMaxEntries {
		t.Fatalf("expand: %v", err)
	}
	for _, bad := range [][]byte{nil, stored[:aclHeaderSize-1], stored[:len(stored)-1], nfs4Blob()} {
		if _, err := nfs4Expand(bad); err == nil {
			t.Fatalf("a malformed ACL of %d bytes accepted", len(bad))
		}
	}
	wrongCount := append([]byte(nil), stored...)
	binary.LittleEndian.PutUint32(wrongCount[4:8], 9)
	if _, err := nfs4Expand(wrongCount); err == nil {
		t.Fatal("an entry count that does not match the size accepted")
	}
}

// modeAttrs records the mode of the file at the moment each attribute is applied.
type modeAttrs struct{ mode map[string]os.FileMode }

func (m *modeAttrs) Name() string                   { return "mode" }
func (m *modeAttrs) Collect(string) ([]Attr, error) { return nil, nil }
func (m *modeAttrs) Apply(p string, a []Attr, _ ApplyOptions) ([]SkippedAttr, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	for _, x := range a {
		m.mode[x.Name] = fi.Mode().Perm()
	}
	return nil, nil
}

// A chmod resets an NFSv4 ACL to what the mode says on ZFS with the default aclmode=discard: the ACL is set after it.
func TestNFS4ACLIsAppliedAfterTheMode(t *testing.T) {
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	acl := nfs4Blob(zfsTrivial0644()...)
	tree := &Tree{Root: &Entry{Kind: KDir, Mode: 0o755, UID: uid, GID: gid, Children: []*Entry{
		{Kind: KFile, Name: "f", Mode: 0o644, UID: uid, GID: gid, Attrs: []Attr{{Name: "freebsd:acl:nfs4", Value: acl}, {Name: "freebsd:extattr:user:x", Value: []byte("1")}}},
	}}, Count: 2}
	ma := &modeAttrs{mode: map[string]os.FileMode{}}
	dest := t.TempDir()
	if err := tree.Extract(dest, FromReaderAt(bytes.NewReader(nil)), ExtractOptions{Attrs: ma}); err != nil {
		t.Fatal(err)
	}
	if got := ma.mode["freebsd:acl:nfs4"]; got != 0o644 {
		t.Fatalf("the ACL was applied while the file had mode %o, before its mode %o was set", got, 0o644)
	}
	if _, ok := ma.mode["freebsd:extattr:user:x"]; !ok {
		t.Fatal("the extended attribute was not applied")
	}
	if fi, _ := os.Stat(filepath.Join(dest, "f")); fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %o", fi.Mode().Perm())
	}
}
