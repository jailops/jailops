package server

import (
	"testing"

	"jailops.net/jailops/internal/service"
)

// Every route has a bound on its request body. The only bodies that are not cut at a size are the two streams below,
// and each names what bounds it instead: a new route that streams its body has to be added here with that reason.
func TestEveryRouteBoundsItsBody(t *testing.T) {
	streamed := map[string]string{
		// the export file is staged under <state dir>/imports, bounded by the free space of that file system and by the
		// number of imports at once (internal/service xport.go); the JSON of ?dry_run=true is cut at MaxBody
		"POST /api/v1/jail-imports": "the export file, streamed",
		// a transfer is cut at limits.file_copy_bytes by the handler
		"PUT /api/v1/jails/{name}/files/{path...}": "limits.file_copy_bytes",
	}
	s, err := New(Config{Svc: new(service.Service)})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, rt := range s.routes {
		key := rt.method + " " + rt.pattern
		lim := s.bodyLimit(rt)
		if _, ok := streamed[key]; ok {
			seen[key] = true
			if lim != 0 {
				t.Errorf("%s: listed as a stream but cut at %d bytes", key, lim)
			}
			if j := s.jsonLimit(rt); j <= 0 || j > s.cfg.MaxBody {
				t.Errorf("%s: a JSON body is cut at %d bytes, want at most MaxBody (%d)", key, j, s.cfg.MaxBody)
			}
			continue
		}
		if lim <= 0 {
			t.Errorf("%s: the request body has no limit", key)
		}
		if s.jsonLimit(rt) != lim {
			t.Errorf("%s: a JSON body is cut at %d, the body at %d", key, s.jsonLimit(rt), lim)
		}
	}
	for k := range streamed {
		if !seen[k] {
			t.Errorf("%s is listed as a stream but is not a route", k)
		}
	}
}
