package service

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// PSProc is one process of the host a PSHost lists: JID 0 is the host itself.
type PSProc struct {
	JID    int
	PCPU   float64
	RSS    int64 // kilobytes
	Etimes int64
	PID    int
	Comm   string
}

// PSHost answers like ps(1) of FreeBSD 15.2-RELEASE run by an unprivileged user (security.bsd.see_other_uids=1),
// as far as the jail readings use it: -J JID selects the processes of that jail, of every user, with or without a
// terminal; -a widens the selection to every process of the host, -J or not; -x changes nothing for -J; every -o
// is one column, and what follows its first = is the header of that column (so `-o pcpu=,rss=` is a single column
// pcpu with the header ",rss="), a column without = has the default header of ps; a header line is printed when
// one column has a header; no matching process is exit status 1 without a message; a -J that is not a number fails.
type PSHost struct{ Procs []PSProc }

// psHeaders are the headers ps prints for a column given without =.
var psHeaders = map[string]string{"pcpu": "%CPU", "rss": "RSS", "etimes": "ELAPSED", "pid": "PID", "comm": "COMMAND"}

func (h PSHost) Run(args ...string) ([]byte, error) {
	all, jid := false, -1
	var cols, heads []string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-J" && i+1 < len(args):
			i++
			n, err := strconv.Atoi(args[i])
			if err != nil {
				// ps takes a jail's name too; the readings never pass one
				return nil, fmt.Errorf("ps: Invalid jail id: %s", args[i])
			}
			jid = n
		case a == "-o" && i+1 < len(args):
			i++
			k, head, named := strings.Cut(args[i], "=")
			if !named {
				head = psHeaders[k]
			}
			cols, heads = append(cols, k), append(heads, head)
		case strings.HasPrefix(a, "-") && !strings.ContainsAny(a, "Jo"):
			all = all || strings.Contains(a, "a")
		default:
			return nil, fmt.Errorf("ps: argument %q the fake does not know", a)
		}
	}
	var b strings.Builder
	if strings.Join(heads, "") != "" {
		b.WriteString(strings.Join(heads, " ") + "\n")
	}
	rows := 0
	for _, p := range h.Procs {
		if !all && jid >= 0 && p.JID != jid {
			continue
		}
		var f []string
		for _, c := range cols {
			switch c {
			case "pcpu":
				f = append(f, fmt.Sprintf("%.1f", p.PCPU))
			case "rss":
				f = append(f, fmt.Sprint(p.RSS))
			case "etimes":
				f = append(f, fmt.Sprint(p.Etimes))
			case "pid":
				f = append(f, fmt.Sprint(p.PID))
			case "comm":
				f = append(f, p.Comm)
			default:
				return nil, fmt.Errorf("ps: keyword %q the fake does not know", c)
			}
		}
		b.WriteString(strings.Join(f, " ") + "\n")
		rows++
	}
	if rows == 0 {
		// a real exit status 1 with nothing on stderr, as ps gives it
		_, err := exec.Command("false").Output()
		return nil, fmt.Errorf("ps: %w", err)
	}
	return []byte(b.String()), nil
}

func TestPSHostAnswersLikePS(t *testing.T) {
	h := PSHost{Procs: []PSProc{{JID: 0, PID: 1, Comm: "init"}, {JID: 3, PID: 40, Comm: "cron"}}}
	if out, err := h.Run("-J", "3", "-o", "pid", "-o", "comm="); err != nil || string(out) != "PID \n40 cron\n" {
		t.Fatalf("%q %v", out, err)
	}
	if out, err := h.Run("-ax", "-J", "3", "-o", "pid="); err != nil || string(out) != "1\n40\n" {
		t.Fatalf("-a widens -J: %q %v", out, err)
	}
	if out, err := h.Run("-J", "3", "-o", "pid=,comm="); err != nil || string(out) != ",comm=\n40\n" {
		t.Fatalf("one column: %q %v", out, err)
	}
	if _, err := h.Run("-J", "web", "-o", "pid="); err == nil {
		t.Fatal("a -J that is not a number")
	}
	if _, err := h.Run("-J", "4", "-o", "pid="); err == nil {
		t.Fatal("no process")
	}
}
