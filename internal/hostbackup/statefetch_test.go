package hostbackup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jailops.net/jailops/sdk/api"
)

// A host whose daemon is stopped finds the state backups of the node with the key file and the node of its
// configuration, and takes one out: the jails' backups are not listed.
func TestTheStateBackupsAreFoundAndTakenOutWithoutAService(t *testing.T) {
	_, nc := nodeServer(t)
	r := newRig(t, rigOpts{node: &nc})
	j := r.jail("web1", "uuid-web1", nil)
	jb, err := r.svc.BackupJail(bg, j, CaptureOptions{})
	if err != nil {
		t.Fatal(err)
	}
	r.svc.deps.State = &stateSource{t: t}
	runs, err := r.svc.RunState(bg)
	if err != nil || len(runs) != 1 || !runs[0].OK {
		t.Fatalf("state run %+v %v", runs, err)
	}
	remote, k, err := OpenStateRepository(bg, r.svc.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	list, err := StateBackups(bg, remote, k)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Snapshot != runs[0].Snapshot || list[0].Host != "host-uuid-1" || list[0].Created.IsZero() {
		t.Fatalf("state backups %+v", list)
	}
	dest := filepath.Join(t.TempDir(), "fetched")
	if err := os.Mkdir(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ExtractState(bg, remote, k, list[0].Snapshot, dest); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(filepath.Join(dest, "state", "objects", "Network", "lan.json")); err != nil || string(raw) != "{}" {
		t.Fatalf("the bundle was not taken out: %q %v", raw, err)
	}
	// a jail's backup is no state backup
	other := filepath.Join(t.TempDir(), "other")
	_ = os.Mkdir(other, 0o700)
	if _, err := ExtractState(bg, remote, k, jb.Targets[0].Run.Snapshot, other); !api.IsCode(err, api.CodeNotFound) {
		t.Fatalf("a jail's backup was taken out as the state: %v", err)
	}
	// without the key file it says how to get it
	cfg := r.svc.cfg
	cfg.KeyPath = filepath.Join(t.TempDir(), "none.key")
	if _, _, err := OpenStateRepository(bg, cfg); !api.IsCode(err, api.CodeNotFound) || !strings.Contains(err.Error(), "jailops backup key import") {
		t.Fatalf("no key: %v", err)
	}
}
