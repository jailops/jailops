package server

import (
	"context"

	"jailops.net/jailops/internal/auth"
)

// WithPeerCred makes a request context look as if it came over the unix socket from the given peer, so tests can
// present uid 0 without running as root.
func WithPeerCred(ctx context.Context, c auth.Cred) context.Context {
	return context.WithValue(ctx, peerKey{}, c)
}

// ConsoleSessions is how many console sessions the server keeps, open or ended.
func ConsoleSessions(s *Server) int {
	s.consoles.mu.Lock()
	defer s.consoles.mu.Unlock()
	return len(s.consoles.byID)
}

// ConsoleEnded reports whether the console session id has ended; a session the server no longer keeps has too.
func ConsoleEnded(s *Server, id string) bool {
	cs := s.consoles.get(id)
	return cs == nil || cs.ended()
}
