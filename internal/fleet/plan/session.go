package plan

import (
	"context"
	"fmt"
	"sync"

	"jailops.net/jailops/internal/fleet/config"
	"jailops.net/jailops/internal/fleet/secrets"
	"jailops.net/jailops/sdk"
)

// Session binds a fleet to its connections for one command run.
type Session struct {
	Fleet *config.Fleet
	Conn  Connector
	Store *secrets.Store
	// Checks is the memory of the looks inside jails; nil means none (every run looks).
	Checks *Checks

	mu      sync.Mutex
	clients map[string]*sdk.Client
}

// NewSession creates a session.
func NewSession(f *config.Fleet, conn Connector, store *secrets.Store) *Session {
	return &Session{Fleet: f, Conn: conn, Store: store, clients: map[string]*sdk.Client{}}
}

// Client returns the (cached) client of a host.
// The connection is made without the lock held, so a host that does not answer holds up only the callers of that host.
func (s *Session) Client(ctx context.Context, host string) (*sdk.Client, error) {
	s.mu.Lock()
	c := s.clients[host]
	s.mu.Unlock()
	if c != nil {
		return c, nil
	}
	h, ok := s.Fleet.Hosts[host]
	if !ok {
		return nil, fmt.Errorf("unknown host %q", host)
	}
	c, err := s.Conn.Connect(ctx, h)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if have := s.clients[host]; have != nil {
		return have, nil // another caller connected first; the connector closes its connections at the end
	}
	s.clients[host] = c
	return c, nil
}

// HostUUID returns the identity the host answers with now (the host_uuid of its server info).
func (s *Session) HostUUID(ctx context.Context, host string) (string, error) {
	c, err := s.Client(ctx, host)
	if err != nil {
		return "", err
	}
	info, err := c.Info(ctx)
	if err != nil {
		return "", fmt.Errorf("host %s: %w", host, err)
	}
	return info.HostUUID, nil
}

// Close releases every connection.
func (s *Session) Close() { s.Conn.Close() }
