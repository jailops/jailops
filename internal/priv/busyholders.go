package priv

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"time"

	"jailops.net/jailops/internal/sys/run"
	"jailops.net/jailops/internal/sys/zfs"
	"jailops.net/jailops/sdk/api"
)

var reCannotUnmount = regexp.MustCompile(`cannot unmount '([^']+)'`)

// withHolders says, in a busy refusal of a destroy or an unmount, what keeps the dataset open: the processes that have
// files, a working directory or a root in the mount point (fstat -f), the mounts below it, and a removed jail on it
// that the kernel has not let go of yet (jls -d: a dying jail keeps its root referenced, with no process left for
// fstat to show). A dataset that stays busy after the retries of the caller has a holder, and the holder is what the
// operator has to find; the error alone only names the mount point. Any other error is returned as it is.
//
// The caller tries again every half second while the dataset is busy, and fstat -f walks the files of every process of
// the host (a tenth of a second and more with a few thousand processes): the holders are looked for once in a series
// of refusals of a mount point and every refusal of the series names them (memo; nil looks every time). Looking for
// them takes at most holdersTime and half the time left to the request, so that the busy answer reaches the caller
// before its deadline.
func withHolders(ctx context.Context, r run.Runner, memo *holderMemo, err error) error {
	if err == nil || r == nil || !(api.IsCode(err, api.CodeBusy) || zfs.IsBusy(err)) {
		return err
	}
	m := reCannotUnmount.FindStringSubmatch(err.Error())
	if m == nil || !strings.HasPrefix(m[1], "/") {
		return err
	}
	held, ok := memo.recall(m[1])
	if !ok {
		held = holdersOf(ctx, r, m[1], memo)
	}
	if len(held) == 0 {
		return err
	}
	msg := err.Error()
	var ae *api.Error
	if errors.As(err, &ae) {
		msg = ae.Message // not "busy: " twice
	}
	return api.Errorf(api.CodeBusy, "%s\nheld by:\n  %s", strings.TrimSpace(msg), strings.Join(held, "\n  "))
}

// holdersTime is the most that looking for the holders of a busy mount point takes.
var holdersTime = 2 * time.Second

// holdersOf looks for what holds the mount point mp, and remembers it in memo when the look was not cut short.
func holdersOf(ctx context.Context, r run.Runner, mp string, memo *holderMemo) []string {
	limit := holdersTime
	if dl, ok := ctx.Deadline(); ok && time.Until(dl)/2 < limit {
		limit = time.Until(dl) / 2
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var held []string
	if res, rerr := r.Run(ctx, run.Cmd{Name: "/usr/bin/fstat", Args: []string{"-f", mp}, Timeout: limit}); rerr == nil {
		for _, l := range firstLines(string(res.Stdout), 9) {
			if !strings.HasPrefix(l, "USER ") { // the heading
				held = append(held, l)
			}
		}
	}
	if res, rerr := r.Run(ctx, run.Cmd{Name: "/sbin/mount", Timeout: limit}); rerr == nil {
		for _, l := range strings.Split(string(res.Stdout), "\n") {
			if strings.Contains(l, " on "+mp+"/") {
				held = append(held, "mount: "+strings.TrimSpace(l))
			}
		}
	}
	if res, rerr := r.Run(ctx, run.Cmd{Name: "/usr/sbin/jls", Args: []string{"-d", "-n", "jid", "name", "path", "dying"}, Timeout: limit}); rerr == nil {
		held = append(held, dyingOn(string(res.Stdout), mp)...)
	}
	if ctx.Err() == nil {
		memo.keep(mp, held)
	}
	return held
}

// holderSeries is how long after a busy refusal of a mount point the next one belongs to the same series of tries (the
// callers try every half second).
var holderSeries = 2 * time.Second

// holderMemo is what the last look found holding each mount point that is refused as busy, while its refusals go on.
type holderMemo struct {
	mu sync.Mutex
	m  map[string]holderNote
}

type holderNote struct {
	held []string
	last time.Time // the last refusal of the series
}

// recall gives what the series of refusals of mp found, when the refusal before is less than holderSeries ago.
func (h *holderMemo) recall(mp string) ([]string, bool) {
	if h == nil {
		return nil, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	for k, n := range h.m {
		if now.Sub(n.last) >= holderSeries {
			delete(h.m, k)
		}
	}
	n, ok := h.m[mp]
	if ok {
		n.last = now
		h.m[mp] = n
	}
	return n.held, ok
}

func (h *holderMemo) keep(mp string, held []string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.m == nil {
		h.m = map[string]holderNote{}
	}
	h.m[mp] = holderNote{held: held, last: time.Now()}
}

// dyingOn picks, from jls -d -n jid name path dying, the dying jails whose root is the mount point or below it.
func dyingOn(table, mp string) []string {
	var out []string
	for _, l := range strings.Split(table, "\n") {
		kv := map[string]string{}
		dying := false
		for _, f := range strings.Fields(l) {
			if k, v, ok := strings.Cut(f, "="); ok {
				kv[k] = v
			} else if f == "dying" {
				dying = true
			}
		}
		if p := kv["path"]; dying && (p == mp || strings.HasPrefix(p, mp+"/")) {
			out = append(out, "jail "+kv["name"]+" (jid "+kv["jid"]+") is removed and still being torn down by the kernel (dying)")
		}
	}
	return out
}

func firstLines(s string, n int) []string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
			if len(out) == n {
				break
			}
		}
	}
	return out
}
