package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jailops.net/jailops/internal/repo/catalog"
)

// lostAttrs reads back no attributes at all: what a restore that dropped an ACL leaves.
type lostAttrs struct{}

func (lostAttrs) Name() string                           { return "lost" }
func (lostAttrs) Collect(string) ([]catalog.Attr, error) { return nil, nil }
func (lostAttrs) Apply(string, []catalog.Attr, catalog.ApplyOptions) ([]catalog.SkippedAttr, error) {
	return nil, nil
}

// A full verification run as root restores ownership and attributes, so an attribute of the catalog that is not on the
// restored file is a loss, not a match.
func TestFullVerifyReportsAnAttributeTheRestoreLost(t *testing.T) {
	dest := t.TempDir()
	if err := os.WriteFile(filepath.Join(dest, "f"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Lstat(filepath.Join(dest, "f"))
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	tree := &catalog.Tree{Root: &catalog.Entry{Kind: catalog.KDir, Mode: 0o755, Children: []*catalog.Entry{
		{Kind: catalog.KFile, Name: "f", Mode: 0o644, UID: uid, GID: gid, MtimeNs: fi.ModTime().UnixNano(),
			Attrs: []catalog.Attr{{Name: "freebsd:acl:nfs4", Value: []byte("acl")}}},
	}}, Count: 2}
	_, probs := compareRestored(tree, dest, true, true, lostAttrs{})
	if len(probs) != 1 || !strings.Contains(probs[0], "freebsd:acl:nfs4") || !strings.Contains(probs[0], "missing") {
		t.Fatalf("problems: %q", probs)
	}
	// without root nothing privileged was restored: the comparison leaves attributes alone
	if _, probs := compareRestored(tree, dest, true, false, lostAttrs{}); len(probs) != 0 {
		t.Fatalf("problems without root: %q", probs)
	}
}
