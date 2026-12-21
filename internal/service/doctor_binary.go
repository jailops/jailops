package service

import (
	"errors"
	"io/fs"
	"os"

	"jailops.net/jailops/sdk/api"
)

// startBinary is the daemon's own binary as it was when the daemon started: its path and the file it was.
type startBinary struct {
	path string
	fi   os.FileInfo
	err  error
}

func lookStartBinary() startBinary {
	p, err := os.Executable()
	if err != nil {
		return startBinary{err: err}
	}
	fi, err := os.Stat(p)
	return startBinary{path: p, fi: fi, err: err}
}

var daemonBinary = lookStartBinary()

// doctorBinary warns when the running jailopsd is not the binary on disk any more: pkg(8) installs a new file under the
// name on an upgrade, the old daemon and helper run on until they are restarted, and a helper that runs a replaced
// binary is older than the package (the helper is in the same package; the daemon cannot see the helper's process).
func (s *Service) doctorBinary(c *checkSet) {
	checkBinary(c, daemonBinary)
}

func checkBinary(c *checkSet, b startBinary) {
	const name = "daemon.binary"
	if b.err != nil {
		c.add(name, api.DoctorUnknown, "the binary of jailopsd was not found when it started: "+b.err.Error(), "")
		return
	}
	fi, err := os.Stat(b.path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		c.add(name, api.DoctorUnknown, "the binary of jailopsd cannot be checked: "+err.Error(), "")
		return
	}
	if err == nil && os.SameFile(fi, b.fi) {
		c.add(name, api.DoctorOK, "jailopsd runs the installed binary", "")
		return
	}
	c.add(name, api.DoctorWarn, "jailopsd runs a binary that was replaced or removed since it started (a package upgrade?): the daemon and the helper are older than what is installed",
		"service jailopsd restart: it restarts the helper too")
}
