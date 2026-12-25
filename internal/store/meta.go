package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"

	"jailops.net/jailops/sdk/api"
)

// Meta is a small key/value table for daemon bookkeeping.
type Meta struct{ s *Store }

// Get returns the value or a not_found error.
func (r *Meta) Get(ctx context.Context, key string) (string, error) {
	var v string
	if err := r.s.r.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = ?", key).Scan(&v); err != nil {
		return "", mapErr(err, "meta "+key)
	}
	return v, nil
}

// Set stores a value.
func (r *Meta) Set(ctx context.Context, key, value string) error {
	if key == "" {
		return api.Errorf(api.CodeInvalid, "empty meta key")
	}
	return r.s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO meta (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", key, value)
		return err
	})
}

// Delete removes a key. Deleting a missing key is not an error.
func (r *Meta) Delete(ctx context.Context, key string) error {
	return r.s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "DELETE FROM meta WHERE key = ?", key)
		return err
	})
}

// HostUUIDOf reads the host UUID of a database file that no process has open, without writing anything next to it (no
// lock, no shared memory file): a restore of the host's state names the host it replaces. A daemon that was killed may
// have left the UUID in the -wal file only: then the database and its -wal are read from a private copy in a hidden
// directory next to it (it holds what the database holds), where SQLite may write what it needs, removed again. It returns "" when the file has none or cannot be read.
func HostUUIDOf(ctx context.Context, path string) string {
	if st, err := os.Stat(path + "-wal"); err == nil && st.Size() > 0 {
		tmp, err := os.MkdirTemp(filepath.Dir(path), ".hostuuid-")
		if err != nil {
			return ""
		}
		defer os.RemoveAll(tmp)
		for _, suffix := range []string{"", "-wal"} {
			raw, err := os.ReadFile(path + suffix)
			if err != nil || os.WriteFile(filepath.Join(tmp, "db"+suffix), raw, 0o600) != nil {
				return ""
			}
		}
		return hostUUIDIn(ctx, "file:"+filepath.ToSlash(filepath.Join(tmp, "db")))
	}
	return hostUUIDIn(ctx, "file:"+filepath.ToSlash(path)+"?mode=ro&immutable=1")
}

func hostUUIDIn(ctx context.Context, dsn string) string {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return ""
	}
	defer db.Close()
	var v string
	if db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = 'host_uuid'").Scan(&v) != nil {
		return ""
	}
	return v
}
