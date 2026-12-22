package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jailops.net/jailops/sdk/api"
)

func TestDoctorWarnsOfAReplacedDaemonBinary(t *testing.T) {
	p := filepath.Join(t.TempDir(), "jailopsd")
	if err := os.WriteFile(p, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	start := startBinary{path: p, fi: fi}
	check := func(want api.DoctorStatus, what string) {
		t.Helper()
		c := &checkSet{}
		checkBinary(c, start)
		if got := checkStatus(c, "daemon.binary"); got != want {
			t.Fatalf("%s: %v, want %v (%+v)", what, got, want, c.list)
		}
	}
	check(api.DoctorOK, "the binary it started from")
	// pkg(8) writes the new file next to the old one and renames it over the name
	if err := os.WriteFile(p+".new", []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(p+".new", p); err != nil {
		t.Fatal(err)
	}
	check(api.DoctorWarn, "replaced")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	check(api.DoctorWarn, "removed")
	c := &checkSet{}
	checkBinary(c, startBinary{err: os.ErrNotExist})
	if got := checkStatus(c, "daemon.binary"); got != api.DoctorUnknown {
		t.Fatalf("not found at the start: %v", got)
	}
	// a stat that fails for another reason (here ENOTDIR: the parent is a file) says nothing about a replacement
	if err := os.WriteFile(p, []byte("a file"), 0o644); err != nil {
		t.Fatal(err)
	}
	c = &checkSet{}
	checkBinary(c, startBinary{path: filepath.Join(p, "jailopsd"), fi: fi})
	if got := checkStatus(c, "daemon.binary"); got != api.DoctorUnknown || !strings.Contains(c.list[0].Message, "not a directory") {
		t.Fatalf("stat failed: %v (%+v)", got, c.list)
	}
}
