package reconcile

import (
	"context"
	"encoding/hex"

	"golang.org/x/sys/unix"
)

// ReadBootID reads kern.boot_id, the random identity FreeBSD gives every boot (16 bytes, as hex). It needs no privilege.
func ReadBootID(context.Context) (string, error) {
	b, err := unix.SysctlRaw("kern.boot_id")
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
