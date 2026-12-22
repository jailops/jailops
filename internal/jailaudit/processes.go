package jailaudit

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"jailops.net/jailops/sdk/api"
)

// Processes is the process list of a running jail as the host's ps(1) gives it (top.JailPS with PSColumns): read on the
// host, so nothing runs in the jail.
type Processes struct {
	// NotRead says why the list was not read ("" when it was).
	NotRead string
	List    []Process
}

// Process is one process of the jail: its user id, its pid, the pid of its parent and its command name (comm, at most
// 19 characters).
type Process struct {
	UID     int
	PID     int
	PPID    int
	Command string
}

// PSColumns are the columns ParsePS reads, in its order: `ps -J JID -o uid= -o pid= -o ppid= -o comm=`.
var PSColumns = []string{"uid", "pid", "ppid", "comm"}

// MaxPIDs is the number of pids named per command.
const MaxPIDs = 5

// ParsePS reads the output of ps with PSColumns: a uid, a pid, the parent's pid and the command name, which may hold
// spaces. A line that does not have that form is skipped.
func ParsePS(out string) []Process {
	var list []Process
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		uid, err1 := strconv.Atoi(f[0])
		pid, err2 := strconv.Atoi(f[1])
		ppid, err3 := strconv.Atoi(f[2])
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		list = append(list, Process{UID: uid, PID: pid, PPID: ppid, Command: strings.Join(f[3:], " ")})
	}
	return list
}

// SystemRoot are the programs of FreeBSD's base that run as root in a jail by design: cron, syslogd, sshd with
// sshd-session, its part for a connection (sshd-auth, the part before the login, runs as the user sshd), and daemon(8),
// which supervises a service and stays root when the service runs as its own user (daemon -u with -r or -P): the
// service is a process of its own and is checked as one. A jail has no init, getty or devd of its own: the host runs
// them.
var SystemRoot = []string{"cron", "syslogd", "sshd", "sshd-session", "daemon"}

func checkRootProcesses(in Input) api.JailAuditCheck {
	const id = "processes.root"
	p := in.Processes
	switch {
	case !in.Running:
		return notChecked(id, "the jail is stopped: the processes of a running jail are read", "")
	case p.NotRead != "":
		return notChecked(id, p.NotRead, "")
	}
	// a root process with a child of another user handed its work to that user: a master that binds a port below 1024
	// and drops its privileges for its workers, as nginx, httpd, php-fpm and postfix do
	dropped := map[int]bool{}
	for _, pr := range p.List {
		if pr.UID != 0 {
			dropped[pr.PPID] = true
		}
	}
	var warn, masters commandPIDs
	for _, pr := range p.List {
		switch {
		case pr.UID != 0 || slices.Contains(SystemRoot, pr.Command):
		case dropped[pr.PID]:
			masters.add(pr)
		default:
			warn.add(pr)
		}
	}
	switch {
	case len(warn.cmds) > 0:
		return found(id, GroupSecurity, api.AuditWarn, "processes that run as root: "+warn.String(),
			"give the service its own user where it can run as one: pw useradd in the jail and the user knob of its rc.d script (NAME_user in /etc/rc.conf) or daemon -u; a service that needs a port below 1024 starts as root and hands its work to a user of its own, as nginx does, or listens on a port above it, which jailops expose JAIL PORT --host-port 443 forwards (IPv4 behind NAT); a command of jailops exec, a shell of jailops shell, an ssh login as root and a job cron started run as root and are listed while they run")
	case len(masters.cmds) > 0:
		return found(id, GroupSecurity, api.AuditInfo, "a root process hands its work to processes of another user: "+masters.String(), "")
	}
	return pass(id, GroupSecurity, fmt.Sprintf("no process runs as root besides the system's own (%s)", strings.Join(SystemRoot, ", ")))
}

// commandPIDs are processes by command, in the order of the list, with their pids.
type commandPIDs struct {
	cmds []string
	pids map[string][]string
}

func (c *commandPIDs) add(p Process) {
	if c.pids == nil {
		c.pids = map[string][]string{}
	}
	if _, ok := c.pids[p.Command]; !ok {
		c.cmds = append(c.cmds, p.Command)
	}
	c.pids[p.Command] = append(c.pids[p.Command], strconv.Itoa(p.PID))
}

// String names each command with at most MaxPIDs pids, and at most MaxListed commands.
func (c commandPIDs) String() string {
	named := make([]string, len(c.cmds))
	for i, cmd := range c.cmds {
		ids, more := c.pids[cmd], ""
		if len(ids) > MaxPIDs {
			more = fmt.Sprintf(" and %d more", len(ids)-MaxPIDs)
			ids = ids[:MaxPIDs]
		}
		named[i] = cmd + " (pid " + strings.Join(ids, ", ") + more + ")"
	}
	return listed(named, 0)
}
