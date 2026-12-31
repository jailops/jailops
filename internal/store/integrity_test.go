package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// The integrity check reads the whole database, which takes seconds on a large audit log. It runs on a connection of
// its own: a token lookup, which every authenticated request makes on the read pool, does not wait for it.
func TestIntegrityCheckLeavesTheReadPoolFree(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "state.db"), Options{Readers: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	inCheck, release := make(chan struct{}), make(chan struct{})
	integrityHook = func() { close(inCheck); <-release }
	defer func() { integrityHook = nil }()
	done := make(chan error, 1)
	go func() { _, err := s.IntegrityCheck(ctx); done <- err }()
	<-inCheck
	lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := s.Tokens.GetByHash(lctx, []byte("none")); err != nil && lctx.Err() != nil {
		t.Fatalf("a token lookup waited %v for the integrity check", time.Since(start))
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
