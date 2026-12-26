package hostbackup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jailops.net/jailops/internal/repo/engine"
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

// failingManifests answers ReadManifest of the node with err, and counts the reads per group.
type failingManifests struct {
	Remote
	err   error
	reads map[string]int
}

func (f *failingManifests) ReadManifest(ctx context.Context, g, snap string) ([]byte, error) {
	f.reads[g]++
	if f.err != nil {
		return nil, f.err
	}
	return f.Remote.ReadManifest(ctx, g, snap)
}

// The listing of the state backups is whole or an error: a manifest the node cannot give (the network, the credential,
// a cancel) fails it, and only a snapshot removed since the listing is skipped. The backups of a jail are not read past
// their first manifest.
func TestTheStateBackupsAreListedWholeOrNotAtAll(t *testing.T) {
	_, nc := nodeServer(t)
	r := newRig(t, rigOpts{node: &nc})
	j := r.jail("web1", "uuid-web1", nil)
	for range 3 {
		if _, err := r.svc.BackupJail(bg, j, CaptureOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	r.svc.deps.State = &stateSource{t: t}
	if runs, err := r.svc.RunState(bg); err != nil || len(runs) != 1 || !runs[0].OK {
		t.Fatalf("state run %+v %v", runs, err)
	}
	remote, k, err := OpenStateRepository(bg, r.svc.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	f := &failingManifests{Remote: remote, reads: map[string]int{}}
	list, err := StateBackups(bg, f, k)
	if err != nil || len(list) != 1 {
		t.Fatalf("%+v %v", list, err)
	}
	for g, n := range f.reads {
		if g != list[0].group && n != 1 {
			t.Errorf("group %s: %d manifests read, the first one says it is no state", g, n)
		}
	}
	for _, e := range []error{context.Canceled, errors.New("connection reset by peer"), api.Errorf(api.CodeForbidden, "no scope restore")} {
		f := &failingManifests{Remote: remote, err: e, reads: map[string]int{}}
		if list, err := StateBackups(bg, f, k); !errors.Is(err, e) {
			t.Errorf("%v: %+v %v", e, list, err)
		}
	}
	f = &failingManifests{Remote: remote, err: fmt.Errorf("%w: gone", engine.ErrNoSnapshot), reads: map[string]int{}}
	if list, err := StateBackups(bg, f, k); err != nil || len(list) != 0 {
		t.Errorf("a snapshot removed since the listing: %+v %v", list, err)
	}
}
