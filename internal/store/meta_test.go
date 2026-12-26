package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// The host UUID of a database that a daemon left without a checkpoint (killed) is still in its -wal file: HostUUIDOf
// reads it there too, and writes nothing next to the database.
func TestHostUUIDOfReadsTheWALOfAnUncleanStop(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(filepath.Join(dir, "jailops.db"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Meta.Set(context.Background(), "host_uuid", "11111111-2222-4333-8444-555555555555"); err != nil {
		t.Fatal(err)
	}
	// what a kill leaves: the database and its -wal as they are on disk while the daemon runs
	killed := t.TempDir()
	for _, n := range []string{"jailops.db", "jailops.db-wal"} {
		raw, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(killed, n), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := HostUUIDOf(context.Background(), filepath.Join(killed, "jailops.db")); got != "11111111-2222-4333-8444-555555555555" {
		t.Fatalf("host uuid %q", got)
	}
	ents, _ := os.ReadDir(killed)
	if len(ents) != 2 {
		t.Fatalf("files next to the database: %v", ents)
	}
}
