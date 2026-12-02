package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"jailops.net/jailops/internal/supervise"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"jailops.net/jailops/internal/service"
	"jailops.net/jailops/sdk/api"
)

// The browser console. The exec protocol is an HTTP upgrade, which a browser cannot open, so the web console
// uses a session instead: POST /api/v1/jails/<n>/console starts a command with a terminal and returns an id,
// GET .../console/<id>/output streams what it prints as server-sent events, POST .../input, POST .../resize and
// DELETE do the rest. The session is the same service.StartExec as the upgrade route (same project rules, same
// per-jail limits, same audit entries) and belongs to the identity that opened it.

const (
	// consoleBuffer is how much output a session keeps for a client that reconnects (Last-Event-ID).
	consoleBuffer = 1 << 20
	consoleChunk  = 16 << 10
	// maxConsoleInput bounds one input request.
	maxConsoleInput = 64 << 10
	// perIdentity and total bound the open console sessions, and apart from them the ended sessions kept for their exit
	// status.
	maxConsolesPerIdentity = 8
	maxConsoles            = 64
	// consoleGrace is how long a console lives with no viewer: a closed browser tab, a crash or a lost network leaves
	// the session behind, and nothing else ends it while limits.exec_idle and exec_max are off (the default). A client
	// that reconnects within it (the browser does, with Last-Event-ID) finds the session as it was. After it the
	// command gets the hangup, as an ssh session whose connection dropped, and consoleHangupWait later the kill.
	// A constant, not a setting: limits.exec_idle ends sessions sooner for whoever wants that.
	consoleGrace      = 5 * time.Minute
	consoleHangupWait = 10 * time.Second
	sigHUP, sigKILL   = 1, 9
	// consoleInvalid is why a session whose credential was revoked, expired or changed is ended.
	consoleInvalid = "the credential is no longer valid"
)

type consoleEvent struct {
	seq  int64
	data []byte
	exit *int
}

type consoleSession struct {
	id string
	// owner is the identity that opened the session: the kind of its credential and its name.
	owner   string
	project string
	jail    string
	st      *service.ExecStart
	cancel  context.CancelFunc

	mu     sync.Mutex
	cond   *sync.Cond
	events []consoleEvent
	size   int
	next   int64
	done   bool
	endAt  time.Time
	last   time.Time

	// viewers is the number of attached output streams; alone is when the last one went (or when the session began).
	viewers int
	alone   time.Time
	// cred is the request of the last viewer, or the one that opened the session: its credential is checked while
	// nobody watches, so that a revoked credential ends such a session too, and it is the actor of the audit entry
	// that ends it. It goes when the session ends.
	cred *rc
	// invalid ends the session for a credential that no longer holds once, whichever stream notices first.
	invalid sync.Once
}

// attach records a viewer and its request; the returned function detaches it.
func (cs *consoleSession) attach(c *rc) func() {
	cs.mu.Lock()
	cs.viewers++
	if !cs.done {
		cs.cred = c
	}
	cs.mu.Unlock()
	return func() {
		cs.mu.Lock()
		cs.viewers--
		if cs.viewers == 0 {
			cs.alone = time.Now()
			cs.shrink()
		}
		cs.mu.Unlock()
	}
}

// orphaned reports why a session without a viewer must end ("": it goes on), and the request it is ended for: the
// credential of the last viewer no longer holds (the kill, as with a viewer), or nobody came back within grace (the
// command gets the hangup). valid checks the credential without counting as its use. A session with a viewer is
// checked by the viewer's stream.
func (cs *consoleSession) orphaned(grace time.Duration, valid func(*rc) bool) (why string, sig int, by *rc) {
	cs.mu.Lock()
	viewers, alone, cred := cs.viewers, cs.alone, cs.cred
	cs.mu.Unlock()
	switch {
	case viewers > 0 || cred == nil:
		return "", 0, nil
	case !valid(cred):
		return consoleInvalid, sigKILL, cred
	case time.Since(alone) >= grace:
		return fmt.Sprintf("no viewer for %s", grace), sigHUP, cred
	}
	return "", 0, nil
}

func (cs *consoleSession) ended() bool {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.done
}

func (cs *consoleSession) endTime() time.Time {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.endAt
}

// shrink keeps what an ended session nobody watches is kept for: its exit status and the last consoleChunk of output
// before it, for a viewer that comes back (Last-Event-ID). cs.mu is held.
func (cs *consoleSession) shrink() {
	if !cs.done || cs.viewers > 0 {
		return
	}
	i, size := len(cs.events)-1, 0
	for i > 0 && size+len(cs.events[i-1].data) <= consoleChunk {
		i--
		size += len(cs.events[i].data)
	}
	cs.events, cs.size = slices.Clone(cs.events[i:]), size
}

type consoleRegistry struct {
	mu   sync.Mutex
	byID map[string]*consoleSession
}

func (r *consoleRegistry) add(cs *consoleSession) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byID == nil {
		r.byID = map[string]*consoleSession{}
	}
	// a session that ended stays a while for its exit status but holds no slot
	n, all := 0, 0
	var gone []*consoleSession
	for _, o := range r.byID {
		if o.ended() {
			gone = append(gone, o)
			continue
		}
		all++
		if o.owner == cs.owner {
			n++
		}
	}
	wait := fmt.Sprintf("a console with no viewer ends after %s", consoleGrace)
	switch {
	case n >= maxConsolesPerIdentity:
		return api.Errorf(api.CodeBusy, "%s already has %d console sessions open", cs.owner, maxConsolesPerIdentity).WithHint("close one first; " + wait)
	case all >= maxConsoles:
		return api.Errorf(api.CodeBusy, "the host has %d console sessions open", maxConsoles).WithHint(wait)
	}
	r.evict(gone, cs.owner)
	r.byID[cs.id] = cs
	return nil
}

// evict bounds the ended sessions that are kept, so that consoles opened and ended in a loop do not pile up: the
// oldest go first, beyond maxConsolesPerIdentity of owner and maxConsoles in all. r.mu is held.
func (r *consoleRegistry) evict(gone []*consoleSession, owner string) {
	slices.SortFunc(gone, func(a, b *consoleSession) int { return a.endTime().Compare(b.endTime()) })
	mine, all := 0, len(gone)
	for _, o := range gone {
		if o.owner == owner {
			mine++
		}
	}
	for _, o := range gone {
		if all <= maxConsoles && (o.owner != owner || mine <= maxConsolesPerIdentity) {
			continue
		}
		delete(r.byID, o.id)
		all--
		if o.owner == owner {
			mine--
		}
	}
}

func (r *consoleRegistry) get(id string) *consoleSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byID[id]
}

func (r *consoleRegistry) remove(id string) {
	r.mu.Lock()
	delete(r.byID, id)
	r.mu.Unlock()
}

// consoleRef stands for a session id in logs, audit entries and errors: whoever holds the id may drive the session
// (with the owner's credential), so only a short hash of it is written down.
func consoleRef(id string) string {
	h := sha256.Sum256([]byte(id))
	return "#" + hex.EncodeToString(h[:4])
}

// consoleObject is the audit object of a request about a console session.
func consoleObject(jail, id string) string {
	return "/api/v1/jails/" + jail + "/console/" + consoleRef(id)
}

// redactConsolePath replaces the session id in a console path by its reference, for the request log.
func redactConsolePath(p string) string {
	rest, ok := strings.CutPrefix(p, "/api/v1/jails/")
	if !ok {
		return p
	}
	jail, after, ok := strings.Cut(rest, "/console/")
	if !ok || strings.Contains(jail, "/") || after == "" {
		return p
	}
	id, tail, _ := strings.Cut(after, "/")
	out := consoleObject(jail, id)
	if tail != "" {
		out += "/" + tail
	}
	return out
}

func newConsoleID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (cs *consoleSession) push(data []byte, exit *int) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.next++
	cs.events = append(cs.events, consoleEvent{seq: cs.next, data: data, exit: exit})
	cs.size += len(data)
	for cs.size > consoleBuffer && len(cs.events) > 1 {
		cs.size -= len(cs.events[0].data)
		cs.events = cs.events[1:]
	}
	if exit != nil {
		cs.done, cs.endAt, cs.cred = true, time.Now(), nil
		cs.shrink()
	}
	cs.cond.Broadcast()
}

func (cs *consoleSession) touch() {
	cs.mu.Lock()
	cs.last = time.Now()
	cs.mu.Unlock()
}

// consoleFor returns the session of the request: it must exist, belong to the caller and to this jail and project.
func (s *Server) consoleFor(c *rc) (*consoleSession, error) {
	cs := s.consoles.get(c.pathArg("id"))
	c.object = consoleObject(c.pathArg("name"), c.pathArg("id"))
	if cs == nil || cs.owner != identityKey(c.actor) || cs.jail != c.pathArg("name") || cs.project != service.ProjectFrom(c.r.Context()) {
		// the same answer for a session that does not exist and for somebody else's
		return nil, api.Errorf(api.CodeNotFound, "console session %s does not exist", consoleRef(c.pathArg("id")))
	}
	return cs, nil
}

// handleConsoleOpen implements POST /api/v1/jails/<n>/console.
func (s *Server) handleConsoleOpen(c *rc) error {
	var req api.ExecRequest
	if err := c.decodeOptional(&req); err != nil {
		return err
	}
	req.TTY = true
	if len(req.Argv) == 0 {
		req.Shell = true
	}
	name := c.pathArg("name")
	c.object = "/api/v1/jails/" + name
	// the session outlives this request
	ctx, cancel := context.WithCancel(context.WithoutCancel(c.r.Context()))
	st, err := s.svc.StartExec(ctx, name, req)
	if err != nil {
		cancel()
		return err
	}
	now := time.Now()
	cs := &consoleSession{id: newConsoleID(), owner: identityKey(c.actor), project: st.Project, jail: name, st: st, cancel: cancel,
		last: now, alone: now}
	cs.cond = sync.NewCond(&cs.mu)
	cs.cred = s.laterRC(c)
	if err := s.consoles.add(cs); err != nil {
		_ = st.Session.Signal(9)
		st.Release()
		cancel()
		return err
	}
	argv := fmt.Sprintf("%q", st.Argv)
	c.detail = "console argv=" + argv
	s.svc.Audit(context.WithoutCancel(c.r.Context()), storeEntry(c, "EXEC", st.Project, "console start argv="+argv))
	go func() {
		defer func() { supervise.Report(nil, "console-session", recover()) }()
		s.runConsole(cs)
	}()
	c.sync(200, map[string]string{"id": cs.id}, "")
	return nil
}

// laterRC is a copy of the request for checks and audit entries after it has ended: its context no longer ends, and
// it holds neither the response writer nor the body of the request that is over.
func (s *Server) laterRC(c *rc) *rc {
	cc := *c
	cc.w = nil
	cc.r = c.r.WithContext(context.WithoutCancel(c.r.Context()))
	cc.r.Body, cc.r.GetBody = http.NoBody, nil
	return &cc
}

// auditEnd writes why the session is ended, in the name of the request by.
func (s *Server) auditEnd(cs *consoleSession, by *rc, why string) {
	o := *by
	o.object = consoleObject(cs.jail, cs.id)
	s.svc.Audit(context.Background(), storeEntry(&o, "EXEC", cs.project, "console ended: "+why))
}

// endInvalid ends a session whose credential no longer holds, watched or not, once: the audit entry, the kill, and the
// end of its input for a command that ignores the signal.
func (s *Server) endInvalid(cs *consoleSession, by *rc) {
	cs.invalid.Do(func() {
		if cs.ended() {
			return
		}
		s.auditEnd(cs, by, consoleInvalid)
		_ = cs.st.Session.Signal(sigKILL)
		_ = cs.st.Session.Stdin().Close()
	})
}

// runConsole pumps the command's output into the session and ends it: idle, too long, without a viewer, or finished.
func (s *Server) runConsole(cs *consoleSession) {
	lim := s.svc.ExecLimitsOf()
	sess := cs.st.Session
	out := make(chan struct{})
	go func() {
		defer close(out)
		buf := make([]byte, consoleChunk)
		for {
			n, err := sess.Stdout().Read(buf)
			if n > 0 {
				cs.push(append([]byte(nil), buf[:n]...), nil)
			}
			if err != nil {
				return
			}
		}
	}()
	exited := make(chan int, 1)
	go func() {
		code, err := sess.Wait()
		if err != nil {
			code = -1
		}
		exited <- code
	}()
	// A nil channel never fires: a limit that is zero is not enforced.
	var maxC, tickC <-chan time.Time
	if lim.Max > 0 {
		maxT := time.NewTimer(lim.Max)
		defer maxT.Stop()
		maxC = maxT.C
	}
	if lim.Idle > 0 {
		tick := time.NewTicker(lim.Idle/4 + time.Millisecond)
		defer tick.Stop()
		tickC = tick.C
	}
	grace := s.cfg.ConsoleGrace
	orphan := time.NewTicker(min(s.cfg.KeepAlive, grace))
	defer orphan.Stop()
	// the kill follows the hangup once, ConsoleHangupWait later; ending stops the checks once one of them was sent
	kill := time.NewTimer(s.cfg.ConsoleHangupWait)
	kill.Stop()
	defer kill.Stop()
	var killC <-chan time.Time
	ending := false
	var code int
loop:
	for {
		select {
		case code = <-exited:
			break loop
		case <-orphan.C:
			if ending {
				continue
			}
			why, sig, by := cs.orphaned(grace, s.stillValid)
			switch {
			case why == "":
				continue
			case sig == sigKILL:
				s.endInvalid(cs, by)
			default:
				s.auditEnd(cs, by, why)
				_ = sess.Signal(sigHUP)
				_ = sess.Stdin().Close()
				kill.Reset(s.cfg.ConsoleHangupWait)
				killC = kill.C
			}
			ending = true
		case <-killC:
			_ = sess.Signal(sigKILL)
		case <-maxC:
			_ = sess.Signal(9)
		case <-tickC:
			cs.mu.Lock()
			idle := time.Since(cs.last) > lim.Idle
			cs.mu.Unlock()
			if idle {
				_ = sess.Signal(9)
			}
		}
	}
	select {
	case <-out:
	case <-time.After(2 * time.Second):
	}
	// the jail's exec slot is free before the exit is told, so a client that sees it can open the next session at once
	_ = sess.Stdin().Close()
	cs.st.Release()
	cs.cancel()
	cs.push(nil, &code)
	// the session stays for a short while so that a client that was reading can fetch the exit status (the timer holds
	// its id only: an ended session that is evicted sooner is not kept alive by it)
	id := cs.id
	time.AfterFunc(2*time.Minute, func() { s.consoles.remove(id) })
}

// handleConsoleOutput implements GET /api/v1/jails/<n>/console/<id>/output: the output as server-sent events whose
// metadata is {"data": <base64>} or {"exit": <status>}. Last-Event-ID resumes after a reconnect.
func (s *Server) handleConsoleOutput(c *rc) error {
	cs, err := s.consoleFor(c)
	if err != nil {
		return err
	}
	fl, ok := c.w.(http.Flusher)
	if !ok {
		return api.Errorf(api.CodeInternal, "streaming is not supported on this connection")
	}
	after := int64(0)
	if h := c.r.Header.Get("Last-Event-ID"); h != "" {
		n, err := strconv.ParseInt(h, 10, 64)
		if err != nil || n < 0 {
			return api.Errorf(api.CodeInvalid, "invalid Last-Event-ID %q", h)
		}
		after = n
	}
	later := s.laterRC(c)
	defer cs.attach(later)()
	_ = http.NewResponseController(c.w).SetWriteDeadline(time.Time{})
	h := c.w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	c.w.WriteHeader(http.StatusOK)
	c.status = 200
	fmt.Fprint(c.w, "retry: 1000\n\n")
	fl.Flush()
	ctx := c.r.Context()
	// wake the wait below when the request ends
	stop := context.AfterFunc(ctx, func() { cs.mu.Lock(); cs.cond.Broadcast(); cs.mu.Unlock() })
	defer stop()
	ka := time.NewTicker(s.cfg.KeepAlive)
	defer ka.Stop()
	var revoked atomic.Bool
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-ka.C:
			}
			// a credential revoked or changed since the session began ends the stream and the session; the check runs
			// on a copy whose context does not end, so a viewer that goes away is not taken for a revoked one
			if ctx.Err() != nil {
				return
			}
			if !s.stillAuthorized(later) {
				s.endInvalid(cs, later)
				revoked.Store(true)
			}
			cs.mu.Lock()
			cs.cond.Broadcast()
			cs.mu.Unlock()
		}
	}()
	for {
		cs.mu.Lock()
		var batch []consoleEvent
		for {
			for _, e := range cs.events {
				if e.seq > after {
					batch = append(batch, e)
				}
			}
			if revoked.Load() {
				cs.mu.Unlock()
				return nil
			}
			if len(batch) > 0 || ctx.Err() != nil {
				break
			}
			cs.cond.Wait()
			if _, err := fmt.Fprint(c.w, ": ping\n\n"); err != nil {
				cs.mu.Unlock()
				return nil
			}
			fl.Flush()
		}
		cs.mu.Unlock()
		if ctx.Err() != nil {
			return nil
		}
		for _, e := range batch {
			var meta []byte
			if e.exit != nil {
				meta, _ = json.Marshal(map[string]int{"exit": *e.exit})
			} else {
				meta, _ = json.Marshal(map[string]string{"data": base64.StdEncoding.EncodeToString(e.data)})
			}
			ev, _ := json.Marshal(api.Event{Type: "console", Timestamp: time.Now().UTC(), Metadata: meta})
			if _, err := fmt.Fprintf(c.w, "id: %d\ndata: %s\n\n", e.seq, ev); err != nil {
				return nil
			}
			after = e.seq
			if e.exit != nil {
				fl.Flush()
				return nil
			}
		}
		fl.Flush()
	}
}

// handleConsoleInput implements POST /api/v1/jails/<n>/console/<id>/input: {"data": "<utf-8 text>"}.
func (s *Server) handleConsoleInput(c *rc) error {
	cs, err := s.consoleFor(c)
	if err != nil {
		return err
	}
	var in struct {
		Data string `json:"data"`
	}
	c.r.Body = http.MaxBytesReader(c.w, c.r.Body, maxConsoleInput+1024)
	if err := c.decode(&in); err != nil {
		return err
	}
	if len(in.Data) > maxConsoleInput {
		return api.Errorf(api.CodeInvalid, "input of %d bytes exceeds %d", len(in.Data), maxConsoleInput)
	}
	cs.touch()
	if _, err := io.WriteString(cs.st.Session.Stdin(), in.Data); err != nil {
		return api.Errorf(api.CodeBusy, "the console session has ended")
	}
	c.sync(200, struct{}{}, "")
	return nil
}

// handleConsoleResize implements POST /api/v1/jails/<n>/console/<id>/resize: {"cols": n, "rows": n}.
func (s *Server) handleConsoleResize(c *rc) error {
	cs, err := s.consoleFor(c)
	if err != nil {
		return err
	}
	var in struct {
		Cols uint16 `json:"cols"`
		Rows uint16 `json:"rows"`
	}
	if err := c.decode(&in); err != nil {
		return err
	}
	if in.Cols < 1 || in.Rows < 1 || in.Cols > 1000 || in.Rows > 1000 {
		return api.Errorf(api.CodeInvalid, "the terminal size must be between 1 and 1000")
	}
	cs.touch()
	_ = cs.st.Session.Resize(in.Rows, in.Cols)
	c.sync(200, struct{}{}, "")
	return nil
}

// handleConsoleClose implements DELETE /api/v1/jails/<n>/console/<id>.
func (s *Server) handleConsoleClose(c *rc) error {
	cs, err := s.consoleFor(c)
	if err != nil {
		return err
	}
	_ = cs.st.Session.Signal(9)
	_ = cs.st.Session.Stdin().Close() // and the end of its input, for a command that ignores the signal
	s.svc.Audit(context.WithoutCancel(c.r.Context()), storeEntry(c, "EXEC", cs.project, "console closed by the client"))
	c.sync(200, struct{}{}, "")
	return nil
}
