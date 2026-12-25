package cli

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"jailops.net/jailops/internal/recipe"
)

// trustServer is a transport that sends every https request to the test server and trusts its certificate, for tests only.
func trustServer(ts *httptest.Server) http.RoundTripper {
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	addr := ts.Listener.Addr().String()
	return &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "example.com"},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
}

// site serves a map of paths and counts the requests.
type site struct {
	*httptest.Server
	mu   sync.Mutex
	got  []string
	hook func(w http.ResponseWriter, r *http.Request) bool
}

func newSite(t *testing.T, files map[string]string) *site {
	t.Helper()
	s := &site{}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.got = append(s.got, r.URL.Path)
		s.mu.Unlock()
		if s.hook != nil && s.hook(w, r) {
			return
		}
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, body)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *site) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.got...)
}

const webRecipe = "steps:\n  - file:\n      path: /usr/local/etc/a.conf\n      source: files/a.conf\n  - file:\n      path: /usr/local/etc/b.conf\n      source: b.conf\n"

func load(t *testing.T, s *site, file string) (*recipeFetcher, *recipe.Loaded, error) {
	t.Helper()
	src, err := parseRecipeURL(file)
	if err != nil {
		t.Fatal(err)
	}
	f, cancel := newRecipeFetcher(context.Background(), src, "1.2.3", trustServer(s.Server))
	t.Cleanup(cancel)
	l, err := recipe.Load(f, src.name, recipe.Values{})
	if f.err != nil {
		err = f.err
	}
	return f, l, err
}

func TestParseRecipeURL(t *testing.T) {
	sha := strings.Repeat("a", 40)
	for _, c := range []struct {
		in, want string
		pinned   bool
		err      string
	}{
		{in: "https://example.org/r/web/recipe.yaml", want: "https://example.org/r/web/recipe.yaml"},
		{in: "https://example.org/r/web/site.yaml", want: "https://example.org/r/web/site.yaml"},
		{in: "https://example.org/r/web/", want: "https://example.org/r/web/recipe.yaml"},
		{in: "https://example.org/", want: "https://example.org/recipe.yaml"},
		{in: "https://github.com/o/r/tree/main/recipes/web", want: "https://raw.githubusercontent.com/o/r/main/recipes/web/recipe.yaml"},
		{in: "https://github.com/o/r/tree/" + sha + "/recipes/web/", want: "https://raw.githubusercontent.com/o/r/" + sha + "/recipes/web/recipe.yaml", pinned: true},
		{in: "https://github.com/o/r/tree/v1.2", want: "https://raw.githubusercontent.com/o/r/v1.2/recipe.yaml"},
		{in: "https://github.com/o/r/blob/main/recipes/web/recipe.yaml", want: "https://raw.githubusercontent.com/o/r/main/recipes/web/recipe.yaml"},
		{in: "https://github.com/o/r/blob/main/web.yaml", want: "https://raw.githubusercontent.com/o/r/main/web.yaml"},
		{in: "https://github.com/o/r", want: "https://github.com/o/r"}, // another shape: a plain URL, the last element is the file
		{in: "https://github.com/o/r/issues/3", want: "https://github.com/o/r/issues/3"},
		{in: "https://gitlab.com/o/r/tree/main/x", want: "https://gitlab.com/o/r/tree/main/x"},
		{in: "book:small-postgresql-server", want: recipeBookRepo + "master/recipes/small-postgresql-server/recipe.yaml"},
		{in: "book:web@v1.0.1", want: recipeBookRepo + "v1.0.1/recipes/web/recipe.yaml"},
		{in: "book:web@" + sha, want: recipeBookRepo + sha + "/recipes/web/recipe.yaml", pinned: true},
		{in: "book:", err: "want book:NAME"},
		{in: "book:../x", err: "want book:NAME"},
		{in: "book:web@", want: recipeBookRepo + "master/recipes/web/recipe.yaml"},
		{in: "http://example.org/r/", err: "only https"},
		{in: "file:///etc/passwd", err: "only https"},
		{in: "https://user:pw@example.org/r/", err: "user name or password"},
		{in: "https://example.org:8443/r/", err: "port"},
		{in: "https://example.org:443/r/", err: "port"},
		{in: "https://example.org/r/?x=1", err: "query"},
		{in: "https://example.org/r/#frag", err: "query"},
		{in: "https:///r/", err: "no host"},
	} {
		got, err := parseRecipeURL(c.in)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: error %v, want %q", c.in, err, c.err)
			}
			continue
		}
		if err != nil || got.String() != c.want || got.pinned != c.pinned {
			t.Errorf("%s: %v %v pinned %v, want %s pinned %v", c.in, got, err, got.pinned, c.want, c.pinned)
		}
	}
}

func TestRecipeFetchReadsOnlyNamedFiles(t *testing.T) {
	s := newSite(t, map[string]string{"/d/recipe.yaml": webRecipe, "/d/files/a.conf": "A\n", "/d/b.conf": "B\n", "/d/other": "never"})
	f, l, err := load(t, s, "https://example.com/d/")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(s.requests(), " "); got != "/d/recipe.yaml /d/files/a.conf /d/b.conf" {
		t.Fatalf("requests: %s", got)
	}
	if f.requests != 3 || len(f.order) != 3 || f.bytes != len(webRecipe)+4 || len(l.Recipe.Steps) != 2 {
		t.Fatalf("requests %d files %d bytes %d steps %d", f.requests, len(f.order), f.bytes, len(l.Recipe.Steps))
	}
}

func TestRecipeSourceOutsideMakesNoRequest(t *testing.T) {
	for _, src := range []string{"../x", "/x", "files/../../x", "./a.conf"} {
		s := newSite(t, map[string]string{"/d/recipe.yaml": "steps:\n  - file:\n      path: /usr/local/etc/a\n      source: " + src + "\n", "/x": "no"})
		_, _, err := load(t, s, "https://example.com/d/")
		if err == nil {
			t.Errorf("source %s: no error", src)
		}
		if got := s.requests(); len(got) != 1 || got[0] != "/d/recipe.yaml" {
			t.Errorf("source %s: requests %v", src, got)
		}
	}
}

func TestRecipeFetchFailures(t *testing.T) {
	big := strings.Repeat("x", 1<<20+1)
	one := strings.Repeat("x", 1<<20)
	files := map[string]string{
		"/d/recipe.yaml": "steps:\n  - file: {path: /usr/local/etc/a, source: a}\n",
		"/d/a":           "a",
	}
	for _, c := range []struct {
		name, want string
		serve      map[string]string
		hook       func(w http.ResponseWriter, r *http.Request) bool
	}{
		{name: "missing", serve: map[string]string{"/d/recipe.yaml": files["/d/recipe.yaml"]}, want: "/d/a: status 404"},
		{name: "server error", hook: func(w http.ResponseWriter, r *http.Request) bool { w.WriteHeader(500); return true }, want: "status 500"},
		{name: "file too large", serve: map[string]string{"/d/recipe.yaml": files["/d/recipe.yaml"], "/d/a": big}, want: "larger than 1 MiB"},
		{name: "not text", serve: map[string]string{"/d/recipe.yaml": files["/d/recipe.yaml"], "/d/a": "a\x00b"}, want: "not text"},
		{name: "redirect to another host", hook: func(w http.ResponseWriter, r *http.Request) bool {
			http.Redirect(w, r, "https://evil.example/d/recipe.yaml", 302)
			return true
		}, want: "another host"},
		{name: "redirect to http", hook: func(w http.ResponseWriter, r *http.Request) bool {
			http.Redirect(w, r, "http://example.com/d/recipe.yaml", 302)
			return true
		}, want: "not https"},
		{name: "fourth redirect", hook: func(w http.ResponseWriter, r *http.Request) bool {
			var n int
			if _, err := fmt.Sscanf(r.URL.Path, "/d/r%d", &n); err == nil || r.URL.Path == "/d/recipe.yaml" {
				http.Redirect(w, r, fmt.Sprintf("/d/r%d", n+1), 302)
				return true
			}
			return false
		}, want: "more than 3 redirects"},
	} {
		s := newSite(t, c.serve)
		s.hook = c.hook
		_, _, err := load(t, s, "https://example.com/d/")
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "https://example.com/d/") {
			t.Errorf("%s: %v, want the URL and %q", c.name, err, c.want)
		}
	}
	// three redirects are fine
	s := newSite(t, map[string]string{"/d/final": files["/d/recipe.yaml"], "/d/a": "a"})
	s.hook = func(w http.ResponseWriter, r *http.Request) bool {
		next := map[string]string{"/d/recipe.yaml": "/d/r1", "/d/r1": "/d/r2", "/d/r2": "/d/final"}[r.URL.Path]
		if next != "" {
			http.Redirect(w, r, next, 302)
			return true
		}
		return false
	}
	if _, _, err := load(t, s, "https://example.com/d/"); err != nil {
		t.Errorf("three redirects: %v", err)
	}
	// exactly 1 MiB is allowed
	s = newSite(t, map[string]string{"/d/recipe.yaml": files["/d/recipe.yaml"], "/d/a": one})
	if _, _, err := load(t, s, "https://example.com/d/"); err != nil {
		t.Errorf("1 MiB: %v", err)
	}
}

func TestRecipeFetchTotalAndCount(t *testing.T) {
	// nine files of 1 MiB are more than 8 MiB in all
	var steps, serve = "steps:\n", map[string]string{}
	for i := range 9 {
		steps += fmt.Sprintf("  - file: {path: /usr/local/etc/f%d, source: f%d}\n", i, i)
		serve[fmt.Sprintf("/d/f%d", i)] = strings.Repeat("y", 1<<20-100)
	}
	serve["/d/recipe.yaml"] = steps
	if _, _, err := load(t, newSite(t, serve), "https://example.com/d/"); err == nil || !strings.Contains(err.Error(), "larger than 8 MiB in all") {
		t.Errorf("total: %v", err)
	}
	// 65 files
	steps, serve = "steps:\n", map[string]string{}
	for i := range 65 {
		steps += fmt.Sprintf("  - file: {path: /usr/local/etc/f%d, source: f%d}\n", i, i)
		serve[fmt.Sprintf("/d/f%d", i)] = "z"
	}
	serve["/d/recipe.yaml"] = steps
	s := newSite(t, serve)
	if _, _, err := load(t, s, "https://example.com/d/"); err == nil || !strings.Contains(err.Error(), "more than 64 files") {
		t.Errorf("count: %v", err)
	}
	if n := len(s.requests()); n != 64 {
		t.Errorf("%d requests, want 64", n)
	}
}

func TestRecipeFetchTimesOut(t *testing.T) {
	s := newSite(t, map[string]string{"/d/recipe.yaml": "steps: []\n"})
	// The server never answers. Returning from the handler would send an empty 200, and on TLS that answer can reach
	// the client between its close_notify (which ends r.Context()) and the close of the socket: the transport then uses
	// it and the fetch reads an empty recipe instead of a timeout. Aborting the handler closes the connection unanswered.
	s.hook = func(w http.ResponseWriter, r *http.Request) bool {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
		panic(http.ErrAbortHandler)
	}
	src, _ := parseRecipeURL("https://example.com/d/")
	f, cancel := newRecipeFetcher(context.Background(), src, "1.2.3", trustServer(s.Server))
	defer cancel()
	f.client.Timeout = 100 * time.Millisecond
	_, err := recipe.Load(f, src.name, recipe.Values{})
	if f.err == nil || !strings.Contains(f.err.Error(), "timed out") || !strings.Contains(f.err.Error(), "https://example.com/d/recipe.yaml") {
		t.Fatalf("%v / %v", err, f.err)
	}
}

func TestRecipeFetchSendsUserAgent(t *testing.T) {
	s := newSite(t, map[string]string{"/d/recipe.yaml": "steps: []\n"})
	var ua string
	s.hook = func(w http.ResponseWriter, r *http.Request) bool { ua = r.Header.Get("User-Agent"); return false }
	if _, _, err := load(t, s, "https://example.com/d/"); err != nil || ua != "jailops/1.2.3" {
		t.Fatalf("%v %q", err, ua)
	}
}

func TestRecipeDigest(t *testing.T) {
	files := map[string]string{"/d/recipe.yaml": webRecipe, "/d/files/a.conf": "A\n", "/d/b.conf": "B\n"}
	d := func(m map[string]string) string {
		f, _, err := load(t, newSite(t, m), "https://example.com/d/")
		if err != nil {
			t.Fatal(err)
		}
		return f.digest("recipe.yaml")
	}
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	want := sha256.Sum256([]byte(sum(webRecipe) + "  recipe.yaml\n" + sum("B\n") + "  b.conf\n" + sum("A\n") + "  files/a.conf\n"))
	// the recipe first, then the others sorted by path
	base := d(files)
	if base != hex.EncodeToString(want[:]) {
		t.Fatalf("digest %s, want %x", base, want)
	}
	if again := d(files); again != base {
		t.Errorf("not stable: %s %s", again, base)
	}
	for _, p := range []string{"/d/recipe.yaml", "/d/files/a.conf", "/d/b.conf"} {
		m := map[string]string{}
		for k, v := range files {
			m[k] = v
		}
		m[p] += "# changed\n"
		if d(m) == base {
			t.Errorf("a change of %s did not change the digest", p)
		}
	}
	// a file the recipe does not name is not part of it
	m := map[string]string{"/d/extra": "x"}
	for k, v := range files {
		m[k] = v
	}
	if d(m) != base {
		t.Error("an unnamed file changed the digest")
	}
}
