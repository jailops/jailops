package priv

import (
	"context"
	"errors"
	"regexp"
	"strings"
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
func withHolders(ctx context.Context, r run.Runner, err error) error {
	if err == nil || r == nil || !(api.IsCode(err, api.CodeBusy) || zfs.IsBusy(err)) {
		return err
	}
	m := reCannotUnmount.FindStringSubmatch(err.Error())
	if m == nil || !strings.HasPrefix(m[1], "/") {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var held []string
	if res, rerr := r.Run(ctx, run.Cmd{Name: "/usr/bin/fstat", Args: []string{"-f", m[1]}, Timeout: 5 * time.Second}); rerr == nil {
		for _, l := range firstLines(string(res.Stdout), 9) {
			if !strings.HasPrefix(l, "USER ") { // the heading
				held = append(held, l)
			}
		}
	}
	if res, rerr := r.Run(ctx, run.Cmd{Name: "/sbin/mount", Timeout: 5 * time.Second}); rerr == nil {
		for _, l := range strings.Split(string(res.Stdout), "\n") {
			if strings.Contains(l, " on "+m[1]+"/") {
				held = append(held, "mount: "+strings.TrimSpace(l))
			}
		}
	}
	if res, rerr := r.Run(ctx, run.Cmd{Name: "/usr/sbin/jls", Args: []string{"-d", "-n", "jid", "name", "path", "dying"}, Timeout: 5 * time.Second}); rerr == nil {
		held = append(held, dyingOn(string(res.Stdout), m[1])...)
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
