package hostbackup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"jailops.net/jailops/internal/repo/engine"
	"jailops.net/jailops/internal/repo/keys"
	"jailops.net/jailops/sdk/api"
)

// The state of a host is restored while its daemon is stopped, because the database and the keys are replaced. These
// functions reach the repository without a Service: the key file and the node of the configuration are all they need.

// StateBackup is a backup of the state bundle of a host in the repository.
type StateBackup struct {
	Snapshot string
	// Host is the UUID of the host the bundle is of.
	Host    string
	Created time.Time
	group   string
}

// OpenStateRepository loads the host key from cfg.KeyPath (unwrapped with the passphrase of the configuration) and opens
// the repository of cfg.Node with it. The caller closes the Remote.
func OpenStateRepository(ctx context.Context, cfg Config) (Remote, *keys.Key, error) {
	cfg = cfg.withDefaults()
	pass, err := cfg.passphrase()
	if err != nil {
		return nil, nil, err
	}
	k, err := keys.Load(cfg.KeyPath, pass)
	if err != nil {
		if isNoKeyFile(err) {
			return nil, nil, api.Errorf(api.CodeNotFound, "there is no backup key at %s", cfg.KeyPath).
				WithHint("start jailopsd, load the key with jailops backup key import (the recovery key JOR1-..., a copy of backup.key or the escrow), stop jailopsd and run this again")
		}
		return nil, nil, err
	}
	if cfg.Node.Address == "" {
		return nil, nil, api.Errorf(api.CodeInvalid, "backup.node has no address: the state backups are on the node")
	}
	if cfg.Node.TLS == nil && cfg.Node.Fingerprint == "" {
		return nil, nil, api.Errorf(api.CodeInvalid, "backup.node needs the fingerprint of the node")
	}
	c, err := newNodeClient(cfg.Node, k)
	if err != nil {
		return nil, nil, err
	}
	r := NewNodeRemote(c)
	if err := r.Refresh(ctx); err != nil {
		r.Close()
		return nil, nil, err
	}
	if d := r.KeyDomain(); d != "" && d != k.DomainID() {
		r.Close()
		return nil, nil, api.Errorf(api.CodeForbidden, "the node holds the backups of key domain %s, the key at %s is of %s", d, cfg.KeyPath, k.DomainID())
	}
	return r, k, nil
}

// StateBackups lists the state backups of the repository that the key opens, newest first. A host that shares the node
// sees the state backups of every host of its key domain, when the node gives it the scope restore.
func StateBackups(ctx context.Context, r Remote, k *keys.Key) ([]StateBackup, error) {
	groups, err := r.Groups(ctx)
	if err != nil {
		return nil, err
	}
	var out []StateBackup
	for _, g := range groups {
		snaps, err := r.ListSnapshots(ctx, g)
		if err != nil {
			return nil, err
		}
	group:
		for _, sm := range snaps {
			if sm.Failed {
				continue
			}
			mb, err := r.ReadManifest(ctx, g, sm.ID)
			if errors.Is(err, engine.ErrNoSnapshot) {
				continue // removed since the listing (retention)
			}
			if err != nil {
				return nil, err // the node, the network, the credential or a cancel: a short list would be a wrong one
			}
			m, err := k.Keys.OpenManifest(mb, g, sm.ID)
			if err != nil {
				continue // another key's backup
			}
			if m.Meta[metaKind] != KindState {
				break group // a group holds the backups of one jail, volume or host state: this one is no state
			}
			out = append(out, StateBackup{Snapshot: sm.ID, Host: m.Host, Created: m.Created, group: g})
		}
	}
	slices.SortFunc(out, func(a, b StateBackup) int { return b.Created.Compare(a.Created) })
	return out, nil
}

// ExtractState restores the state backup snapshot into dest, a directory of this user that nobody else can enter (the
// bundle holds the keys of the host in clear). Every chunk and every file is checked by the engine on the way.
func ExtractState(ctx context.Context, r Remote, k *keys.Key, snapshot, dest string) (StateBackup, error) {
	all, err := StateBackups(ctx, r, k)
	if err != nil {
		return StateBackup{}, err
	}
	i := slices.IndexFunc(all, func(b StateBackup) bool { return b.Snapshot == snapshot })
	if i < 0 {
		return StateBackup{}, api.Errorf(api.CodeNotFound, "no state backup %s in the repository", snapshot)
	}
	b := all[i]
	if err := ensurePrivateDir(dest); err != nil {
		return b, err
	}
	if ents, err := os.ReadDir(dest); err != nil || len(ents) > 0 {
		return b, fmt.Errorf("%s must be an empty directory", dest)
	}
	_, err = engine.Restore(ctx, engine.RestoreOptions{Key: k, Repo: r, Group: b.group, Snapshot: b.Snapshot,
		Stream: "state", Dest: dest, NoChown: true})
	return b, mapEngineErr(err)
}
