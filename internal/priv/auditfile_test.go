package priv

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The helper's own audit file is root's alone (0600, whatever the umask or a file that was there said), and a file
// newsyslog moved away is followed by a new one at the same path.
func TestAuditFileIsPrivateAndFollowsRotation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "jailops-priv.log")
	if err := os.WriteFile(p, []byte("before\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a, err := NewFileAuditor(p)
	if err != nil {
		t.Fatal(err)
	}
	a.Log(AuditEvent{Req: 1, Op: OpZFSCreate, Outcome: "ok"})
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
	if err := os.Rename(p, p+".0"); err != nil { // newsyslog
		t.Fatal(err)
	}
	a.Log(AuditEvent{Req: 2, Op: OpZFSDestroy, Outcome: "ok"})
	old, _ := os.ReadFile(p + ".0")
	cur, _ := os.ReadFile(p)
	if !strings.Contains(string(old), "before") || !strings.Contains(string(old), `"op":"zfs.create"`) || !strings.Contains(string(cur), `"op":"zfs.destroy"`) || strings.Contains(string(cur), "zfs.create") {
		t.Errorf("rotated:\n%s\ncurrent:\n%s", old, cur)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the new file: %v %v", fi.Mode(), err)
	}
	link := filepath.Join(t.TempDir(), "link.log")
	os.Symlink(p, link)
	if _, err := NewFileAuditor(link); err == nil {
		t.Error("the audit file is opened through a symbolic link")
	}
}

// The reconcile loop reads the host all the time: the start and the success of a request that only reads leave no
// line; its failure, and every request that changes something, do.
func TestAuditLeavesOutSuccessfulReads(t *testing.T) {
	var b bytes.Buffer
	a := NewAuditor(&b)
	for _, ev := range []AuditEvent{
		{Op: OpZFSGet, Outcome: "start"}, {Op: OpZFSGet, Outcome: "ok"},
		{Op: OpPFRead, Outcome: "ok"}, {Op: OpRun, Target: map[string]string{"name": "pfctl"}, Outcome: "ok"},
		{Op: OpRun, Target: map[string]string{"name": "kldstat"}, Outcome: "start"},
		{Op: OpFSRead, Target: map[string]string{"path": "/jails/projects/p/jails/web/spec.json"}, Outcome: "ok"},
	} {
		a.Log(ev)
	}
	if b.Len() != 0 {
		t.Errorf("reads were logged:\n%s", b.String())
	}
	for _, ev := range []AuditEvent{
		{Op: OpZFSGet, Outcome: "forbidden", Err: "outside"},
		{Op: OpZFSDestroy, Outcome: "start"}, {Op: OpZFSDestroy, Outcome: "ok"},
		{Op: OpRun, Target: map[string]string{"name": "pkg"}, Outcome: "ok"},
		{Op: OpRun, Target: map[string]string{"name": "pfctl"}, Outcome: "exit"},
		// a read of a tenant's file is a read of its data
		{Op: OpFSRead, Target: map[string]string{"path": "/jails/projects/p/jails/web/root/etc/master.passwd"}, Outcome: "ok"},
		{Op: OpFSRead, Target: map[string]string{"path": "/jails/projects/p/volumes/data/x"}, Outcome: "ok"},
	} {
		a.Log(ev)
	}
	if n := strings.Count(b.String(), "\n"); n != 7 {
		t.Errorf("%d lines for 7 events that change something, failed or read a tenant's file:\n%s", n, b.String())
	}
}
