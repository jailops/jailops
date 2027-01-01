package daemon

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"filippo.io/age"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"time"

	"jailops.net/jailops/internal/auth"
	"jailops.net/jailops/internal/state"
	"jailops.net/jailops/internal/store"
	"jailops.net/jailops/internal/sys/zfs"
	"jailops.net/jailops/sdk/api"
)

func goArch() string {
	if runtime.GOARCH == "arm64" {
		return "arm64"
	}
	return "amd64"
}

// hostIdentity returns the persistent host UUID. A first start (no uuid stored) creates it. Any other failure to read
// it stops the start: a new identity made from a transient read error would orphan the backups, the hub registration
// and every plan that names this host. An empty stored value is corrupt and stops the start as well.
func hostIdentity(ctx context.Context, db *store.Store) (string, error) {
	v, err := db.Meta.Get(ctx, "host_uuid")
	switch {
	case err == nil && v != "":
		return v, nil
	case err == nil:
		return "", fmt.Errorf("daemon: the stored host uuid is empty: the database is damaged; restore it from a copy (docs/upgrade.md) or, to adopt this machine as a new host, remove the host_uuid row on purpose")
	case !api.IsCode(err, api.CodeNotFound):
		return "", fmt.Errorf("daemon: reading the host uuid (the start stops so that no new identity is made from a read error): %w", err)
	}
	id := state.NewUUID()
	if err := db.Meta.Set(ctx, "host_uuid", id); err != nil {
		return "", fmt.Errorf("daemon: storing the host uuid: %w", err)
	}
	return id, nil
}

// loadOrCreateKey reads the seal key (mode 0600) or creates it. It seals TOTP
// secrets; it never lives in the database it protects.
func loadOrCreateKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		raw, derr := hex.DecodeString(string(trimNL(b)))
		if derr != nil || len(raw) != auth.SealKeySize {
			return nil, fmt.Errorf("daemon: %s is not a valid seal key", path)
		}
		return raw, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	k, err := auth.NewSealKey()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(k)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// loadOrCreateSecretsKey reads the host's age identity (the key sealed environment values are opened with), or
// creates it, with mode 0600, on first start.
func loadOrCreateSecretsKey(path string) (*age.X25519Identity, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		ids, perr := age.ParseIdentities(bytes.NewReader(b))
		if perr != nil || len(ids) != 1 {
			return nil, fmt.Errorf("daemon: %s is not a single age identity", path)
		}
		id, ok := ids[0].(*age.X25519Identity)
		if !ok {
			return nil, fmt.Errorf("daemon: %s is not an age X25519 identity", path)
		}
		return id, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte("# created by jailopsd; the public key is the recipient to seal secrets to\n# "+id.Recipient().String()+"\n"+id.String()+"\n"), 0o600); err != nil {
		return nil, err
	}
	return id, nil
}

func trimNL(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}

// waitForLayout runs ensureLayout, and waits while the root helper cannot use the JailOps dataset (its pool was not
// imported at boot: the helper keeps the root inactive and answers forbidden for every name below it). Exiting would
// make daemon(8) start the daemon again every ten seconds with a message that names no cause; waiting, the daemon asks
// the helper to verify the root again (verify: a pool imported since makes it usable, and the answer names the cause),
// logs the cause and the fix at most once a minute, backs off to a try a minute, and goes on by itself once the pool is
// imported. It ends when ctx ends (the daemon is stopped).
func waitForLayout(ctx context.Context, z zfs.Client, cfg Config, verify func(context.Context, string) error, log *slog.Logger,
	now func() time.Time, wait func(context.Context, time.Duration) error) error {
	delay := 5 * time.Second
	var said time.Time
	for {
		err := ensureLayout(ctx, z, cfg)
		if err == nil || !api.IsCode(err, api.CodeForbidden) || verify == nil {
			return err
		}
		cause := err
		if verr := verify(ctx, cfg.Dataset); verr == nil {
			// the root is usable now
			if err = ensureLayout(ctx, z, cfg); err == nil || !api.IsCode(err, api.CodeForbidden) {
				return err
			}
			cause = err
		} else if !api.IsCode(verr, api.CodeAlreadyExists) {
			cause = verr
		}
		if t := now(); said.IsZero() || t.Sub(said) >= time.Minute {
			said = t
			log.Error("the JailOps dataset cannot be used: waiting for it", "dataset", cfg.Dataset, "err", cause, "hint", layoutHint(cfg.Dataset, cause))
		}
		if werr := wait(ctx, delay); werr != nil {
			return fmt.Errorf("daemon: the dataset %s cannot be used: %w", cfg.Dataset, cause)
		}
		delay = min(2*delay, time.Minute)
	}
}

// layoutHint says what fixes the cause the root helper gave for a JailOps dataset it cannot use.
func layoutHint(dataset string, cause error) string {
	var ae *api.Error
	switch {
	case strings.Contains(cause.Error(), "is not imported"):
		pool, _, _ := strings.Cut(dataset, "/")
		return "import its pool (zpool import " + pool + "); the daemon goes on within a minute"
	case errors.As(cause, &ae) && ae.Hint != "":
		return ae.Hint + "; the daemon goes on within a minute"
	}
	return "service jailops_priv checkconfig says why the helper does not use it; the daemon goes on within a minute of the fix"
}

// sleepCtx waits for d or for the end of ctx.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// ensureLayout creates the JailOps datasets on first start and refuses to run
// on a dataset that exists but is not owned by JailOps.
func ensureLayout(ctx context.Context, z zfs.Client, cfg Config) error {
	for _, ds := range []struct{ name, kind string }{
		{cfg.Dataset, "root"}, {cfg.Dataset + "/images", "images"}, {cfg.Dataset + "/projects", "projects"},
		{cfg.Dataset + "/deleted", "deleted"}, {cfg.Dataset + "/state", "state"},
	} {
		ok, err := z.Exists(ctx, ds.name)
		if err != nil {
			return fmt.Errorf("daemon: checking dataset %s: %w", ds.name, err)
		}
		if ok {
			p, err := z.Get(ctx, ds.name, "jailops:managed")
			if err != nil {
				return fmt.Errorf("daemon: reading dataset %s: %w", ds.name, err)
			}
			if p["jailops:managed"].Value != "on" {
				return fmt.Errorf("daemon: dataset %s exists and is not managed by JailOps; refusing to use it", ds.name)
			}
			continue
		}
		props := map[string]string{"jailops:managed": "on", "jailops:kind": ds.kind}
		switch ds.kind {
		case "root":
			props["mountpoint"] = cfg.MountBase
		case "projects":
			props["canmount"], props["mountpoint"] = "off", "none"
		}
		if err := z.Create(ctx, zfs.CreateOpts{Name: ds.name, Props: props}); err != nil {
			return fmt.Errorf("daemon: creating dataset %s: %w", ds.name, err)
		}
	}
	return nil
}
