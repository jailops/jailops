package service

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"jailops.net/jailops/internal/lifecycle"
	"jailops.net/jailops/sdk/api"
)

// A storage that cannot be read when the daemon looks for its jails (its pool was not imported at boot, a disk failed,
// an enclosure came up late) hides its own jails and no others: the registry keeps the jails of every storage that
// could be read, doctor names the one that could not and why, and RetryStorages looks at it again every minute, so a
// pool imported later is picked up without a restart.

// StorageRetryInterval is how often RetryStorages runs while a storage cannot be read.
const StorageRetryInterval = time.Minute

// noteStorages records which of the storages looked at could be read: bad maps a storage that could not to why.
func (s *Service) noteStorages(looked []lifecycle.Storage, bad map[string]error) {
	s.stMu.Lock()
	defer s.stMu.Unlock()
	if s.unavail == nil {
		s.unavail = map[string]string{}
	}
	for _, st := range looked {
		if err := bad[st.Name]; err != nil {
			if _, was := s.unavail[st.Name]; !was {
				s.log.Warn("a storage cannot be read: its jails are not known until it can; JailOps looks again every minute", "storage", st.Name, "dataset", st.Root, "err", err)
			}
			s.unavail[st.Name] = err.Error()
		} else {
			delete(s.unavail, st.Name)
		}
	}
}

// unavailableStorages returns the storages that could not be read when they were last looked at, and why.
func (s *Service) unavailableStorages() map[string]string {
	s.stMu.RLock()
	defer s.stMu.RUnlock()
	out := make(map[string]string, len(s.unavail))
	for k, v := range s.unavail {
		out[k] = v
	}
	return out
}

// unavailablePrefix begins the problem of a jail kept in the registry while its storage cannot be read.
const unavailablePrefix = "storage unavailable: "

// kickStorages asks the loop of RunStorageRetries for a retry now. The retry runs there, with the daemon's own admin
// assertion: the caller of a refresh of the registry (a project's rename) may not verify a storage root, and its refusal
// would hide the real cause.
func (s *Service) kickStorages() {
	select {
	case s.storageKicks() <- struct{}{}:
	default:
	}
}

func (s *Service) storageKicks() chan struct{} {
	s.stMu.Lock()
	defer s.stMu.Unlock()
	if s.storageKick == nil {
		s.storageKick = make(chan struct{}, 1)
	}
	return s.storageKick
}

// installRegistry makes m the registry. A jail known before whose storage cannot be read now stays in it, with the
// problem said: it is not gone, only out of reach.
func (s *Service) installRegistry(m map[string]*jailEntry, bad map[string]error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, e := range s.jails {
		why := bad[e.jail.Spec.Storage]
		if why == nil || m[k] != nil {
			continue
		}
		kept := *e
		kept.problems = nil
		for _, p := range e.problems {
			if !strings.HasPrefix(p, unavailablePrefix) {
				kept.problems = append(kept.problems, p)
			}
		}
		kept.problems = append(kept.problems, unavailablePrefix+e.jail.Spec.Storage+": "+why.Error())
		m[k] = &kept
	}
	s.jails = m
}

// RetryStorages looks again at every storage that could not be read: it asks the root helper to verify its root once
// more (a pool imported since makes it usable) and reads the jails on it. The jails found are added to the registry,
// and those with boot.autostart start when the boot of the host they missed is the current one (reconcile.BootLate).
// ctx carries the admin assertion the helper needs to verify a root.
func (s *Service) RetryStorages(ctx context.Context) {
	if s.life == nil {
		return
	}
	bad := s.unavailableStorages()
	names := make([]string, 0, len(bad))
	for n := range bad {
		names = append(names, n)
	}
	sort.Strings(names)
	var started []string
	for _, n := range names {
		si, ok := s.storage(n)
		if !ok {
			s.stMu.Lock()
			delete(s.unavail, n) // the storage was deleted meanwhile
			s.stMu.Unlock()
			continue
		}
		st := si.lifecycle()
		if err := s.registrar().RegisterStorage(ctx, si.Root); err != nil && !api.IsCode(err, api.CodeAlreadyExists) {
			// the helper's own check names the cause (a pool that is not imported), not only "outside every root"
			s.noteStorages([]lifecycle.Storage{st}, map[string]error{n: err})
			continue
		}
		// where the storage is mounted could not be read while it was away (loadStorages took a guess): read it now
		if n != DefaultStorage || si.Root != s.d.Root {
			if mb := s.mountBaseOf(ctx, si.Root); mb != si.MountBase {
				si = s.addStorage(n, si.Spec, si.Root, mb)
				st = si.lifecycle()
			}
		}
		found, unread := s.life.DiscoverOn(ctx, []lifecycle.Storage{st})
		s.noteStorages([]lifecycle.Storage{st}, unread)
		if unread[n] != nil {
			continue
		}
		// a jail kept while the storage was away that is not on it any more is gone
		here := map[string]bool{}
		for _, f := range found {
			here[f.Key] = true
		}
		s.mu.Lock()
		for k, e := range s.jails {
			if e.jail.Spec.Storage == n && !here[k] && slices.ContainsFunc(e.problems, func(p string) bool { return strings.HasPrefix(p, unavailablePrefix) }) {
				delete(s.jails, k)
				s.log.Info("a jail of a storage that can be read again is not on it any more", "jail", k, "storage", n)
			}
		}
		s.mu.Unlock()
		var added []string
		for _, f := range found {
			s.mu.RLock()
			e, known := s.jails[f.Key]
			s.mu.RUnlock()
			if known && e.jail.Spec.Storage != n {
				s.log.Warn("a jail on a storage that can be read again has the name of a jail on another storage: it is not shown", "jail", f.Key, "storage", n, "other", e.jail.Spec.Storage)
				continue
			}
			s.place(f.Key, n)
			if err := s.refreshJail(ctx, f.Key); err != nil {
				s.unplace(f.Key)
				s.log.Warn("jail cannot be rebuilt", "jail", f.Key, "err", err)
				continue
			}
			added = append(added, f.Key)
		}
		s.log.Info("a storage can be read again: its jails are known", "storage", n, "jails", fmt.Sprint(len(added)))
		started = append(started, added...)
	}
	if len(started) > 0 && s.d.Reconciler != nil {
		s.d.Reconciler.BootLate(started)
	}
}

// RunStorageRetries runs RetryStorages every StorageRetryInterval, and when kickStorages asks, until ctx ends.
func (s *Service) RunStorageRetries(ctx context.Context) {
	t := time.NewTicker(StorageRetryInterval)
	defer t.Stop()
	kick := s.storageKicks()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-kick:
		}
		s.RetryStorages(ctx)
	}
}

// doctorStorages names each storage whose jails could not be read: they are not shown and do not start until it can be.
func (s *Service) doctorStorages(c *checkSet) {
	bad := s.unavailableStorages()
	if len(bad) == 0 {
		c.add("storage.available", api.DoctorOK, "every storage can be read", "")
		return
	}
	names := make([]string, 0, len(bad))
	for n := range bad {
		names = append(names, n)
	}
	sort.Strings(names)
	var parts []string
	for _, n := range names {
		parts = append(parts, n+" ("+bad[n]+")")
	}
	c.add("storage.available", api.DoctorFail, "storages that cannot be read: "+strings.Join(parts, "; ")+
		"; their jails are not shown and do not start until they can be, and JailOps looks again every minute",
		"import the pool of the storage (zpool import POOL); its jails are picked up within a minute, and those with boot.autostart start")
}
