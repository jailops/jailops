package service

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"jailops.net/jailops/internal/validate"
	"jailops.net/jailops/sdk/api"
)

// A jail can go away without JailOps: FreeBSD's own `service jail stop` (or restart, onestop) removes every jail jls
// lists, `jail -r` by hand does, and so does a jail whose processes all end (killed, out of memory). Without a word the
// jail would just show as stopped, and a service would be down with nobody told. JailOps knows which jails it has
// running (it started them, or found them running when it started) and which it stopped: a jail it had running that a
// pass of the loop finds gone without a stop of its own was stopped outside JailOps. That gives an event
// (jail-stopped-outside), the reason StoppedOutside on the jail's Ready condition and a doctor line until the next start
// of the jail, and the loop starts a jail with boot.autostart again (reconcile: a few times an hour at most).

// outsideState is what JailOps knows of the power of its jails (under mu): up are the jails it has running, gone the
// time each jail it had running was found stopped outside it.
type outsideState struct {
	mu   sync.Mutex
	up   map[string]bool
	gone map[string]time.Time
}

func (o *outsideState) setUp(key string, up bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.up == nil {
		o.up, o.gone = map[string]bool{}, map[string]time.Time{}
	}
	o.up[key] = up
	if up {
		delete(o.gone, key) // the next start acknowledges a stop outside JailOps
	}
}

func (o *outsideState) isUp(key string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.up[key]
}

// since is when the jail was found stopped outside JailOps (zero when it was not).
func (o *outsideState) since(key string) time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.gone[key]
}

func (o *outsideState) markGone(key string, at time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.up[key] = false
	o.gone[key] = at
}

// forget drops what is kept of a deleted jail: a new jail of the name starts from nothing.
func (o *outsideState) forget(key string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.up, key)
	delete(o.gone, key)
}

// move takes what is kept of a jail to its new key (a rename).
func (o *outsideState) move(key, newKey string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if v, ok := o.up[key]; ok {
		o.up[newKey] = v
		delete(o.up, key)
	}
	if v, ok := o.gone[key]; ok {
		o.gone[newKey] = v
		delete(o.gone, key)
	}
}

func (o *outsideState) goneList() map[string]time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make(map[string]time.Time, len(o.gone))
	for k, v := range o.gone {
		out[k] = v
	}
	return out
}

// noteRunningAtStart records the jails of the registry that run when the daemon starts as running: they were started
// before (by an earlier daemon, before a restart).
func (s *Service) noteRunningAtStart(running map[string]int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for key := range running {
		if _, ok := s.jails[key]; ok {
			s.outside.setUp(key, true)
		}
	}
}

// StoppedOutside implements reconcile.StopWatcher: it says whether the jail of key, which a pass of the loop did not find
// running, was stopped outside JailOps, and records it then (once per stop). A jail an operation holds is left to the
// operation; the running state is read again under the jail's lock, so a start or stop that ran during the pass is not
// taken for one.
func (s *Service) StoppedOutside(ctx context.Context, key string) bool {
	if !s.outside.isUp(key) || s.d.Jails == nil {
		return false
	}
	unlock, err := s.locks.tryLock("look at a jail that is gone "+key, jailLock(key))
	if err != nil {
		return false
	}
	defer unlock()
	if !s.outside.isUp(key) {
		return false
	}
	if _, up, err := s.d.Jails.Get(ctx, key); err != nil || up {
		return false
	}
	s.mu.RLock()
	_, known := s.jails[key]
	s.mu.RUnlock()
	if !known {
		return false
	}
	now := s.now().UTC()
	s.markStopped(key)
	s.outside.markGone(key, now)
	project, name := validate.SplitQualified(key)
	s.log.Warn("a jail was stopped outside JailOps (FreeBSD's service jail stop, jail -r, or all its processes ended): its own shutdown and the JailOps hooks did not run",
		"jail", name, "project", project)
	s.emitIn(ctx, project, "jail-stopped-outside", "/api/v1/jails/"+name)
	return true
}

// outsideCondition gives the Ready condition of a stopped jail that was stopped outside JailOps the reason
// StoppedOutside. A Ready condition that says something else (Invalid: the configuration does not render) is kept.
func outsideCondition(conds []api.Condition, at time.Time) []api.Condition {
	c := api.Condition{Type: "Ready", Status: api.ConditionFalse, Reason: "StoppedOutside", Since: at,
		Message: "the jail was stopped outside JailOps at " + at.Format(time.RFC3339) +
			" (FreeBSD's service jail stop, jail -r, or all its processes ended); its next start clears this"}
	for i := range conds {
		if conds[i].Type == "Ready" {
			if conds[i].Reason == api.ConditionStopped {
				conds[i] = c
			}
			return conds
		}
	}
	return append(conds, c)
}

// doctorStoppedOutside names the jails that were stopped outside JailOps since their last start.
func (s *Service) doctorStoppedOutside(c *checkSet) {
	gone := s.outside.goneList()
	var l []string
	for key, at := range gone {
		project, name := validate.SplitQualified(key)
		l = append(l, project+"/"+name+" ("+at.Format(time.RFC3339)+")")
	}
	if len(l) == 0 {
		c.add("jails.stopped_outside", api.DoctorOK, "no jail was stopped outside JailOps", "")
		return
	}
	sort.Strings(l)
	c.add("jails.stopped_outside", api.DoctorWarn, "jails stopped outside JailOps, without their shutdown and the JailOps hooks: "+strings.Join(l, ", "),
		"FreeBSD's service jail stop and restart stop every jail jls lists, those of JailOps too, unless jail_list in rc.conf names the jails they are for; start the jail again with jailops start (that clears this line)")
}
