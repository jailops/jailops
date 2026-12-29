package priv

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"log/syslog"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Auditor writes one structured line per privileged request, as JSON, to an
// io.Writer: stderr, a file or syslog. File contents, rulesets, property
// values and command arguments beyond the program name are never logged.
type Auditor struct {
	l *slog.Logger
}

// NewAuditor logs JSON lines to w.
func NewAuditor(w io.Writer) *Auditor {
	return &Auditor{l: slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.MessageKey {
				a.Key = "event"
			}
			return a
		},
	}))}
}

// NewSyslogAuditor logs JSON lines to syslog with the facility authpriv and the level info: FreeBSD's syslog.conf
// writes them to /var/log/auth.log (mode 0600), not to the console and not to /var/log/messages, which every local
// user may read. The lines name API users, jails, datasets and paths.
func NewSyslogAuditor(tag string) (*Auditor, error) {
	w, err := syslog.New(syslog.LOG_INFO|syslog.LOG_AUTHPRIV, tag)
	if err != nil {
		return nil, err
	}
	return NewAuditor(w), nil
}

// DefaultAuditFile is the helper's own audit log (rc.d: -log): root's, mode 0600, outside the datasets of JailOps, so
// that the daemon can neither read nor remove it. newsyslog rotates it (packaging/newsyslog.conf).
const DefaultAuditFile = "/var/log/jailops-priv.log"

// NewFileAuditor logs JSON lines to the file path, appended to and kept at mode 0600. A file newsyslog moved away is
// noticed at the next line, which goes to a new file at path.
func NewFileAuditor(path string) (*Auditor, error) {
	w := &auditFile{path: path}
	if err := w.open(); err != nil {
		return nil, err
	}
	return NewAuditor(w), nil
}

type auditFile struct {
	mu   sync.Mutex
	path string
	f    *os.File
	fi   os.FileInfo
}

func (a *auditFile) open() error {
	f, err := os.OpenFile(a.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", a.path)
	}
	if err == nil {
		err = f.Chmod(0o600)
	}
	if err != nil {
		f.Close()
		return err
	}
	if a.f != nil {
		a.f.Close()
	}
	a.f, a.fi = f, fi
	return nil
}

func (a *auditFile) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if fi, err := os.Lstat(a.path); err != nil || !os.SameFile(fi, a.fi) {
		if err := a.open(); err != nil {
			return 0, err
		}
	}
	return a.f.Write(p)
}

// discardAuditor drops everything (tests).
func discardAuditor() *Auditor { return NewAuditor(io.Discard) }

// AuditEvent describes one request.
type AuditEvent struct {
	Conn    uint64
	UID     uint32
	PID     int32
	Req     uint64
	Op      string
	Admin   string
	Target  map[string]string
	Outcome string // "start", "ok" or an error code
	Err     string
	Dur     time.Duration
}

// readOps are the operations that only look at the host, and readPrograms the commands of run.exec whose rules accept
// only forms that read (CommandRules). The reconcile loop runs them all the time, and a line for each would bury what
// changed: their successes are not logged; a refusal or a failure is. fs.read_file of a file in a jail's root or a
// volume is logged all the same (quiet).
var (
	readOps = map[string]bool{
		OpZFSList: true, OpZFSGet: true, OpZFSExists: true, OpZFSHolds: true, OpZFSWritten: true, OpZFSGUID: true,
		OpZFSClones: true, OpZFSOrigin: true, OpZFSListPools: true, OpZFSActiveFeatures: true,
		OpJailList: true, OpJailGet: true, OpPFValidate: true, OpPFRead: true, OpPFTableShow: true,
		OpNetList: true, OpNetIPv6Forwarding: true, OpFSRead: true, OpFSListLogs: true, OpMountsStale: true, OpStorageList: true,
		OpHostIdentityRead: true, OpHostSnapshotList: true, OpHostFirewallRead: true, OpHostPendingRead: true, OpSysctl: true,
	}
	readPrograms = map[string]bool{"pfctl": true, "kldstat": true, "uname": true, "freebsd-version": true, "netstat": true, "rctl": true}
)

// quiet says whether an event is the start or the success of a request that only reads.
func quiet(ev AuditEvent) bool {
	if ev.Outcome != "start" && ev.Outcome != "ok" {
		return false
	}
	if ev.Op == OpFSRead && reTenantTree.MatchString(ev.Target["path"]) {
		return false // a read of a file a tenant wrote (a jail's root, a volume) is a read of the tenant's data
	}
	return readOps[ev.Op] || ev.Op == OpRun && readPrograms[ev.Target["name"]]
}

// reTenantTree matches a path inside a jail's root or a volume below a storage mount.
var reTenantTree = regexp.MustCompile(`/projects/[^/]+/(jails/[^/]+/root|volumes/[^/]+)(/|$)`)

// Log writes the event; the start and the success of a request that only reads are left out (quiet).
func (a *Auditor) Log(ev AuditEvent) {
	if a == nil || quiet(ev) {
		return
	}
	attrs := []any{
		slog.Uint64("conn", ev.Conn), slog.Uint64("uid", uint64(ev.UID)), slog.Int("pid", int(ev.PID)),
		slog.Uint64("req", ev.Req), slog.String("op", ev.Op), slog.String("outcome", ev.Outcome),
	}
	if ev.Admin != "" {
		attrs = append(attrs, slog.String("admin", ev.Admin))
	}
	if len(ev.Target) > 0 {
		attrs = append(attrs, slog.Any("target", ev.Target))
	}
	if ev.Err != "" {
		attrs = append(attrs, slog.String("error", clip(ev.Err, 300)))
	}
	if ev.Dur > 0 {
		attrs = append(attrs, slog.Int64("dur_ms", ev.Dur.Milliseconds()))
	}
	lvl := slog.LevelInfo
	if ev.Outcome != "ok" && ev.Outcome != "start" {
		lvl = slog.LevelWarn
	}
	a.l.Log(context.Background(), lvl, "priv.request", attrs...)
}

// Note logs a connection level event.
func (a *Auditor) Note(msg string, attrs ...any) {
	if a != nil {
		a.l.Info(msg, attrs...)
	}
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// targetKeys are the argument fields that name what a request acts on.
var targetKeys = []string{"name", "snapshot", "target", "dataset", "anchor", "path", "iface", "jail", "from", "to", "conf", "table", "tag", "src", "dst", "addr", "uplink", "requester_ip"}

// auditTarget extracts the named targets of a request. For commands only the
// program (or the jail command's first word) is recorded.
func auditTarget(op string, raw json.RawMessage) map[string]string {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	out := map[string]string{}
	for _, k := range targetKeys {
		if v, ok := m[k]; ok {
			var s string
			if json.Unmarshal(v, &s) == nil && s != "" {
				out[k] = clip(s, 200)
			}
		}
	}
	if strings.HasPrefix(op, "zfs.") {
		for _, k := range []string{"snapshots", "names"} {
			var l []string
			if json.Unmarshal(m[k], &l) == nil && len(l) > 0 {
				out[k] = clip(strings.Join(l, ","), 300)
			}
		}
	}
	if v, ok := m["argv"]; ok {
		var l []string
		if json.Unmarshal(v, &l) == nil && len(l) > 0 {
			out["cmd"] = clip(l[0], 100)
			if op == OpExecSession {
				// The program and how many arguments it got: a command line may carry a secret, and the log is
				// readable by whoever reads the helper's logs.
				out["argv"] = clip(l[0], 100) + " (" + strconv.Itoa(len(l)-1) + " arguments)"
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
