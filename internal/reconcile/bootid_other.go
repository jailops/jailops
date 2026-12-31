//go:build !freebsd

package reconcile

import "context"

// ReadBootID gives nothing outside FreeBSD: the boot is then told by kern.boottime.
func ReadBootID(context.Context) (string, error) { return "", nil }
