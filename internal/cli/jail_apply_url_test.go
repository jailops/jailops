package cli_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"jailops.net/jailops/sdk/api"
)

const urlRecipe = "vars:\n  site: {default: example.test}\nsteps:\n  - package: [nginx]\n  - file:\n      path: /usr/local/etc/nginx/site.conf\n      source: files/site.conf\n      template: true\n  - service: {name: nginx, enabled: true, running: true}\n"
const urlSite = "server_name ${site};\n"

// recipeSite serves a recipe directory over https and makes the client trust it; every https URL goes to it.
func recipeSite(t *testing.T, h *harness, files map[string]string) *[]string {
	t.Helper()
	var got []string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.Path)
		if body, ok := files[r.URL.Path]; ok {
			fmt.Fprint(w, body)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(ts.Close)
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	addr := ts.Listener.Addr().String()
	h.recipeRT = &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "example.com"},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	return &got
}

func urlHarness(t *testing.T) (*harness, *[]string) {
	h := newHarness(t)
	h.seed()
	h.srv.SeedJail(api.Jail{Metadata: api.ObjectMeta{Name: "web", Project: "main"}, Spec: api.JailSpec{Image: "freebsd-15"}, Status: api.JailStatus{Power: api.PowerRunning}})
	got := recipeSite(t, h, map[string]string{
		"/r/web/recipe.yaml":                                          urlRecipe,
		"/r/web/files/site.conf":                                      urlSite,
		"/o/p/" + strings.Repeat("c", 40) + "/web/recipe.yaml":        urlRecipe,
		"/o/p/" + strings.Repeat("c", 40) + "/web/files/site.conf":    urlSite,
		"/jailops/jailops-recipes/master/recipes/web/recipe.yaml":     urlRecipe,
		"/jailops/jailops-recipes/master/recipes/web/files/site.conf": urlSite,
	})
	return h, got
}

var digestRe = regexp.MustCompile(`recipe sha256 ([0-9a-f]{64})`)

func TestJailApplyURLValidateShowsDigestAndAsksNothing(t *testing.T) {
	h, got := urlHarness(t)
	out, errOut, code := h.run("", "jail", "apply", "-f", "https://example.com/r/web/", "--validate")
	if code != 0 || !strings.Contains(out, "recipe is valid: 3 steps") {
		t.Fatalf("exit %d out %q err %q", code, out, errOut)
	}
	if !strings.Contains(errOut, "Recipe https://example.com/r/web/recipe.yaml: 2 files, ") || !digestRe.MatchString(errOut) {
		t.Fatalf("summary: %q", errOut)
	}
	if strings.Join(*got, " ") != "/r/web/recipe.yaml /r/web/files/site.conf" || len(h.srv.ApplyCalls()) != 0 {
		t.Fatalf("requests %v, applies %d", *got, len(h.srv.ApplyCalls()))
	}
	// the file form is the same recipe; a Book name and a GitHub address reach raw.githubusercontent.com
	for _, f := range []string{"https://example.com/r/web/recipe.yaml", "book:web", "https://github.com/jailops/jailops-recipes/tree/master/recipes/web"} {
		if _, e, code := h.run("", "jail", "apply", "-f", f, "--validate"); code != 0 || digestRe.FindString(e) != digestRe.FindString(errOut) {
			t.Errorf("%s: exit %d %q", f, code, e)
		}
	}
	// a blob address of a file
	if _, e, code := h.run("", "jail", "apply", "-f", "https://github.com/jailops/jailops-recipes/blob/master/recipes/web/recipe.yaml", "--validate"); code != 0 {
		t.Errorf("blob: %d %q", code, e)
	}
}

func TestJailApplyURLRefusals(t *testing.T) {
	h, _ := urlHarness(t)
	for in, want := range map[string]string{
		"http://example.com/r/web/":       "only https",
		"file:///tmp/x":                   "only https",
		"https://u:p@example.com/r/web/":  "user name or password",
		"https://example.com:8443/r/web/": "port",
		"https://example.com/r/nothing/":  "status 404",
	} {
		_, e, code := h.run("", "jail", "apply", "-f", in, "--validate")
		if code == 0 || !strings.Contains(e, want) || !strings.Contains(e, strings.SplitN(in, "://", 2)[0]) {
			t.Errorf("%s: exit %d %q, want %q", in, code, e, want)
		}
	}
	if len(h.srv.ApplyCalls()) != 0 {
		t.Error("the daemon was asked")
	}
}

func TestJailApplyURLSha256(t *testing.T) {
	h, _ := urlHarness(t)
	_, e, _ := h.run("", "jail", "apply", "-f", "https://example.com/r/web/", "--validate")
	digest := digestRe.FindStringSubmatch(e)[1]
	// the right digest applies without a question (no terminal, no -y)
	if _, e, code := h.run("", "jail", "apply", "web", "-f", "https://example.com/r/web/", "--sha256", digest); code != 0 {
		t.Fatalf("pinned: exit %d %q", code, e)
	}
	if len(h.srv.ApplyCalls()) != 1 {
		t.Fatalf("applies %d", len(h.srv.ApplyCalls()))
	}
	// another digest: nothing is sent, both digests are printed
	other := strings.Repeat("0", 64)
	_, e, code := h.run("", "jail", "apply", "web", "-f", "https://example.com/r/web/", "--sha256", other, "-y")
	if code == 0 || !strings.Contains(e, digest) || !strings.Contains(e, other) || len(h.srv.ApplyCalls()) != 1 {
		t.Fatalf("exit %d %q applies %d", code, e, len(h.srv.ApplyCalls()))
	}
	// a digest that is not one, and a local path
	if _, e, code := h.run("", "jail", "apply", "web", "-f", "https://example.com/r/web/", "--sha256", "abc"); code != 2 || !strings.Contains(e, "64 hex") {
		t.Errorf("short digest: %d %q", code, e)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "recipe.yaml"), []byte("steps:\n  - package: [nginx]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, e, code := h.run("", "jail", "apply", "web", "-f", dir, "--sha256", digest); code != 2 || !strings.Contains(e, "--sha256") {
		t.Errorf("local path: %d %q", code, e)
	}
}

func TestJailApplyURLAsksWhenNotPinned(t *testing.T) {
	h, _ := urlHarness(t)
	url := "https://example.com/r/web/"
	// no terminal, no -y: it fails and sends nothing
	_, e, code := h.run("", "jail", "apply", "web", "-f", url)
	if code == 0 || !strings.Contains(e, "-y") || !strings.Contains(e, "Apply the recipe from https://example.com/r/web/recipe.yaml (sha256 ") ||
		!strings.Contains(e, ", 3 steps) to jail web?") || len(h.srv.ApplyCalls()) != 0 {
		t.Fatalf("exit %d %q", code, e)
	}
	// an answer on standard input
	if _, e, code := h.run("n\n", "jail", "apply", "web", "-f", url); code == 0 || len(h.srv.ApplyCalls()) != 0 {
		t.Fatalf("no: exit %d %q", code, e)
	}
	if _, e, code := h.run("y\n", "jail", "apply", "web", "-f", url); code != 0 || len(h.srv.ApplyCalls()) != 1 {
		t.Fatalf("yes: exit %d %q", code, e)
	}
	if _, e, code := h.run("", "jail", "apply", "web", "-f", url, "-y"); code != 0 || len(h.srv.ApplyCalls()) != 2 {
		t.Fatalf("-y: exit %d %q", code, e)
	}
	// a dry run never asks
	if _, e, code := h.run("", "jail", "apply", "web", "-f", url, "--dry-run"); code != 0 || strings.Contains(e, "Apply the recipe") {
		t.Fatalf("dry run: exit %d %q", code, e)
	}
	// a commit in the URL fixes the content: no question
	sha := strings.Repeat("c", 40)
	if _, e, code := h.run("", "jail", "apply", "web", "-f", "https://github.com/o/p/tree/"+sha+"/web"); code != 0 {
		t.Fatalf("commit: exit %d %q", code, e)
	}
}

// The request a recipe from a URL sends is the one a local copy of the same files sends.
func TestJailApplyURLRequestEqualsLocal(t *testing.T) {
	h, _ := urlHarness(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "files"), 0o755); err != nil {
		t.Fatal(err)
	}
	for p, body := range map[string]string{"recipe.yaml": urlRecipe, "files/site.conf": urlSite} {
		if err := os.WriteFile(filepath.Join(dir, p), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"--set", "site=shop.test"}
	if _, e, code := h.run("", append([]string{"jail", "apply", "web", "-f", dir}, args...)...); code != 0 {
		t.Fatal(e)
	}
	if _, e, code := h.run("", append([]string{"jail", "apply", "web", "-f", "https://example.com/r/web/", "-y"}, args...)...); code != 0 {
		t.Fatal(e)
	}
	calls := h.srv.ApplyCalls()
	if len(calls) != 2 || !reflect.DeepEqual(calls[0].Req, calls[1].Req) {
		t.Fatalf("%d calls, requests differ:\n%+v\n%+v", len(calls), calls[0].Req, calls[len(calls)-1].Req)
	}
	// the digest does not depend on the variables
	_, e1, _ := h.run("", "jail", "apply", "-f", "https://example.com/r/web/", "--validate")
	_, e2, _ := h.run("", "jail", "apply", "-f", "https://example.com/r/web/", "--validate", "--set", "site=other.test")
	if digestRe.FindString(e1) != digestRe.FindString(e2) {
		t.Errorf("digest changed with a variable: %q %q", e1, e2)
	}
}
