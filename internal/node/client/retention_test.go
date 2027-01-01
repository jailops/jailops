package client

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"jailops.net/jailops/internal/node/wire"
)

// A host sends its policy's retention with a commit only to a node that says it keeps it: a node of an earlier release
// decodes the commit strictly and would refuse the field, and hosts and node are upgraded one at a time.
func TestRetentionIsSentOnlyToANodeThatKeepsIt(t *testing.T) {
	for _, accepts := range []bool{false, true} {
		var mu sync.Mutex
		var commit map[string]any
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var meta any = map[string]any{}
			switch {
			case strings.HasSuffix(r.URL.Path, "/sessions"):
				meta = wire.SessionInfo{ID: "s1", Group: "g", Snapshot: "snap", LeaseMs: 60000, AcceptsRetention: accepts}
			case strings.HasSuffix(r.URL.Path, "/commit"):
				b, _ := io.ReadAll(r.Body)
				mu.Lock()
				_ = json.Unmarshal(b, &commit)
				mu.Unlock()
				meta = map[string]any{"format": 1}
			}
			m, _ := json.Marshal(meta)
			_ = json.NewEncoder(w).Encode(map[string]any{"type": "sync", "status": "Success", "status_code": 200, "metadata": json.RawMessage(m)})
		}))
		c, err := New(Config{Address: strings.TrimPrefix(srv.URL, "https://"), TLS: &tls.Config{InsecureSkipVerify: true}, Attempts: 1})
		if err != nil {
			t.Fatal(err)
		}
		s, err := c.Begin(context.Background(), "g", "snap", "")
		if err != nil {
			t.Fatal(err)
		}
		s.CarryRetention(wire.Retention{Policy: "shop/nightly", Last: 2})
		if _, err := s.Commit(context.Background()); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		_, sent := commit["retention"]
		mu.Unlock()
		if sent != accepts {
			t.Errorf("node accepts retention %v: the commit carried it %v (%v)", accepts, sent, commit)
		}
		srv.Close()
	}
}
