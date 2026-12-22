package jailaudit

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"jailops.net/jailops/sdk/api"
)

// Processes is the process list of a running jail as the host's ps(1) gives it (`ps -J JID -o uid= -o pid= -o comm=`):
// read on the host, so nothing runs in the jail.
type Processes struct {
	// NotRead says why the list was not read ("" when it was).
	NotRead string
	List    []Process
}

// Process is one process of the jail: its user id, its pid and its command name (comm, at most 19 characters).
type Process struct {
	UID     int
	PID     int
	Command string
}

// ParsePS reads the output of `ps -o uid= -o pid= -o comm=`: a uid, a pid and the command name, which may hold spaces.
// A line that does not have that form is skipped.
func ParsePS(out string) []Process {
	var list []Process
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		uid, err1 := strconv.Atoi(f[0])
		pid, err2 := strconv.Atoi(f[1])
		if err1 != nil || err2 != nil {
			continue
		}
		list = append(list, Process{UID: uid, PID: pid, Command: strings.Join(f[2:], " ")})
	}
	return list
}

// SystemRoot are the programs of FreeBSD's base that run as root in a jail by design: cron, syslogd, sshd with
// sshd-session, its part for a connection before it changes to the user, and daemon(8), which supervises a service and
// stays root when the service runs as its own user (daemon -u with -r or -P): the service is a process of its own and
// is checked as one. A jail has no init, getty or devd of its own: the host runs them.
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
	// one entry per command, with its pids
	var cmds []string
	pids := map[string][]string{}
	for _, pr := range p.List {
		if pr.UID != 0 || slices.Contains(SystemRoot, pr.Command) {
			continue
		}
		if _, ok := pids[pr.Command]; !ok {
			cmds = append(cmds, pr.Command)
		}
		pids[pr.Command] = append(pids[pr.Command], strconv.Itoa(pr.PID))
	}
	if len(cmds) == 0 {
		return pass(id, GroupSecurity, fmt.Sprintf("no process runs as root besides the system's own (%s)", strings.Join(SystemRoot, ", ")))
	}
	named := make([]string, len(cmds))
	for i, c := range cmds {
		named[i] = c + " (pid " + strings.Join(pids[c], ", ") + ")"
	}
	return found(id, GroupSecurity, api.AuditWarn, "processes that run as root: "+listed(named, 0),
		"give the service its own user: pw useradd in the jail and the user knob of its rc.d script (NAME_user in /etc/rc.conf) or daemon -u; a command of jailops exec, a shell of jailops shell and a job cron started run as root and are listed while they run")
}
