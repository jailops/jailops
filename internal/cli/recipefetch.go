package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"jailops.net/jailops/internal/recipe"
	"jailops.net/jailops/internal/validate"
)

// The limits of a recipe fetched from a URL: the sizes of a local recipe (validate), a count of files and the time.
const (
	recipeFetchMaxFiles   = 64
	recipeFetchMaxRedirs  = 3
	recipeFetchRequestMax = 15 * time.Second
	recipeFetchTotalMax   = 60 * time.Second
	recipeBookRepo        = "https://raw.githubusercontent.com/jailops/jailops-recipes/"
)

var (
	bookNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	bookRefRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	commitRe   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha256Re   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// isRecipeURL reports whether -f names a recipe to fetch: an https URL, or the Book short form book:NAME.
func isRecipeURL(file string) bool {
	return strings.HasPrefix(file, "https://") || strings.HasPrefix(file, "http://") || strings.HasPrefix(file, "file:") ||
		strings.HasPrefix(file, "book:")
}

// recipeSource is where a recipe is: base is a URL that ends in a slash, name the recipe file below it.
type recipeSource struct {
	base   *url.URL
	name   string
	pinned bool // the URL names a commit: its content cannot change
}

// String is the URL of the recipe file as it is fetched.
func (s recipeSource) String() string { return s.base.String() + s.name }

// parseRecipeURL reads the value of -f: the four forms of a URL (a file, a directory, a GitHub tree or blob address, and
// book:NAME[@REF]). It refuses what is not https on port 443 without credentials, and says why.
func parseRecipeURL(file string) (recipeSource, error) {
	if rest, ok := strings.CutPrefix(file, "book:"); ok {
		name, ref, _ := strings.Cut(rest, "@")
		if ref == "" {
			ref = "master"
		}
		if !bookNameRe.MatchString(name) || !bookRefRe.MatchString(ref) {
			return recipeSource{}, usagef("%s: want book:NAME or book:NAME@REF (a name of the Recipe Book, a branch, a tag or a commit)", file)
		}
		u, _ := url.Parse(recipeBookRepo + ref + "/recipes/" + name + "/")
		return recipeSource{base: u, name: recipe.RecipeFile, pinned: commitRe.MatchString(ref)}, nil
	}
	u, err := url.Parse(file)
	if err != nil {
		return recipeSource{}, usagef("%s: not a URL", file)
	}
	switch {
	case u.Scheme != "https":
		return recipeSource{}, usagef("%s: only https is fetched (got %q)", file, u.Scheme)
	case u.User != nil:
		return recipeSource{}, usagef("%s: a URL with a user name or password is refused", file)
	case u.Hostname() == "" || u.Opaque != "":
		return recipeSource{}, usagef("%s: no host", file)
	case u.Port() != "":
		return recipeSource{}, usagef("%s: a port is refused (https on 443 only)", file)
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return recipeSource{}, usagef("%s: a query or a fragment is refused", file)
	}
	if strings.EqualFold(u.Host, "github.com") {
		if s, ok := githubRaw(u); ok {
			return s, nil
		}
	}
	dir, name := path.Split(u.Path)
	if dir == "" {
		dir = "/"
	}
	if name == "" {
		name = recipe.RecipeFile
	}
	base := *u
	base.Path, base.RawPath = dir, ""
	return recipeSource{base: &base, name: name}, nil
}

// githubRaw rewrites https://github.com/OWNER/REPO/tree/REF/PATH (a directory) and /blob/REF/PATH/FILE (a file) to the
// address of raw.githubusercontent.com. Any other shape is not rewritten.
func githubRaw(u *url.URL) (recipeSource, bool) {
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 4 || (parts[2] != "tree" && parts[2] != "blob") {
		return recipeSource{}, false
	}
	owner, repo, kind, ref, rest := parts[0], parts[1], parts[2], parts[3], parts[4:]
	if owner == "" || repo == "" || ref == "" {
		return recipeSource{}, false
	}
	name := recipe.RecipeFile
	if kind == "blob" {
		if len(rest) == 0 {
			return recipeSource{}, false
		}
		name, rest = rest[len(rest)-1], rest[:len(rest)-1]
	}
	p := "/" + owner + "/" + repo + "/" + ref + "/"
	for _, r := range rest {
		if r != "" {
			p += r + "/"
		}
	}
	base := &url.URL{Scheme: "https", Host: "raw.githubusercontent.com", Path: p}
	return recipeSource{base: base, name: name, pinned: commitRe.MatchString(ref)}, true
}

// recipeFetcher is an fs.FS over HTTPS for recipe.Load: it asks for one file when the recipe names it, keeps what it read
// in memory and holds the limits. recipe.Load checks that a name is a clean relative path before it opens it, so a name
// that leaves the directory of the recipe never becomes a request.
type recipeFetcher struct {
	base      *url.URL
	ctx       context.Context
	client    *http.Client
	userAgent string
	files     map[string]*fetchedFile
	order     []string // the names fetched, for the count
	bytes     int
	requests  int
	err       error // the first failure, with the URL and the reason
}

type fetchedFile struct {
	data []byte
	err  error
}

// newRecipeFetcher makes a fetcher for src. The whole fetch ends after recipeFetchTotalMax; rt replaces the transport
// of the client (tests trust their server with it), nil is Go's default transport.
func newRecipeFetcher(ctx context.Context, src recipeSource, version string, rt http.RoundTripper) (*recipeFetcher, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(ctx, recipeFetchTotalMax)
	f := &recipeFetcher{base: src.base, ctx: ctx, userAgent: "jailops/" + version, files: map[string]*fetchedFile{}}
	f.client = &http.Client{
		Transport: rt,
		Timeout:   recipeFetchRequestMax,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			switch {
			case len(via) > recipeFetchMaxRedirs:
				return fmt.Errorf("more than %d redirects", recipeFetchMaxRedirs)
			case req.URL.Scheme != "https":
				return fmt.Errorf("redirected to %s, which is not https", req.URL.Scheme)
			case req.URL.Host != via[0].URL.Host:
				return fmt.Errorf("redirected to another host (%s)", req.URL.Host)
			}
			return nil
		},
	}
	return f, cancel
}

// Open returns the file name below the base URL.
func (f *recipeFetcher) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) || name == "." {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	e, ok := f.files[name]
	if !ok {
		e = &fetchedFile{}
		e.data, e.err = f.fetch(name)
		f.files[name] = e
		if e.err != nil {
			if f.err == nil {
				f.err = e.err
			}
		} else {
			f.order = append(f.order, name)
			f.bytes += len(e.data)
		}
	}
	if e.err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: e.err}
	}
	return &fetchedHandle{Reader: bytes.NewReader(e.data), name: path.Base(name), size: int64(len(e.data))}, nil
}

// fetch asks for one file. The error names the URL and the reason, never a body.
func (f *recipeFetcher) fetch(name string) ([]byte, error) {
	u := *f.base
	u.Path, u.RawPath = f.base.Path+name, ""
	fail := func(format string, a ...any) ([]byte, error) {
		return nil, fmt.Errorf("%s: %s", u.String(), fmt.Sprintf(format, a...))
	}
	if len(f.order) >= recipeFetchMaxFiles {
		return fail("the recipe names more than %d files", recipeFetchMaxFiles)
	}
	req, err := http.NewRequestWithContext(f.ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return fail("not a URL")
	}
	req.Header.Set("User-Agent", f.userAgent)
	f.requests++
	resp, err := f.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		if f.ctx.Err() != nil || isTimeout(err) {
			return fail("timed out (%s for a file, %s for the recipe)", recipeFetchRequestMax, recipeFetchTotalMax)
		}
		return fail("%v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fail("status %d", resp.StatusCode)
	}
	if resp.ContentLength > validate.RecipeFileMax {
		return fail("larger than %d MiB", validate.RecipeFileMax>>20)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, validate.RecipeFileMax+1))
	switch {
	case err != nil && (f.ctx.Err() != nil || isTimeout(err)):
		return fail("timed out (%s for a file, %s for the recipe)", recipeFetchRequestMax, recipeFetchTotalMax)
	case err != nil:
		return fail("read: %v", err)
	case len(data) > validate.RecipeFileMax:
		return fail("larger than %d MiB", validate.RecipeFileMax>>20)
	case f.bytes+len(data) > validate.RecipeTotalMax:
		return fail("the files of the recipe are larger than %d MiB in all", validate.RecipeTotalMax>>20)
	case !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0:
		return fail("not text")
	}
	return data, nil
}

func isTimeout(err error) bool {
	var t interface{ Timeout() bool }
	return errors.As(err, &t) && t.Timeout()
}

// fetchedHandle is an open file of the fetcher.
type fetchedHandle struct {
	*bytes.Reader
	name string
	size int64
}

func (h *fetchedHandle) Stat() (fs.FileInfo, error) { return h, nil }
func (h *fetchedHandle) Close() error               { return nil }
func (h *fetchedHandle) Name() string               { return h.name }
func (h *fetchedHandle) Size() int64                { return h.size }
func (h *fetchedHandle) Mode() fs.FileMode          { return 0o444 }
func (h *fetchedHandle) ModTime() time.Time         { return time.Time{} }
func (h *fetchedHandle) IsDir() bool                { return false }
func (h *fetchedHandle) Sys() any                   { return nil }

// digest is the sha256 of the lines "HEXSHA256-OF-FILE  PATH\n" of every file read, the recipe file first and the others
// sorted by path: it covers the recipe and every file it names, and not the variables.
func (f *recipeFetcher) digest(recipeName string) string {
	names := make([]string, 0, len(f.order))
	for _, n := range f.order {
		if n != recipeName {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range append([]string{recipeName}, names...) {
		if e := f.files[n]; e != nil && e.err == nil {
			sum := sha256.Sum256(e.data)
			fmt.Fprintf(h, "%s  %s\n", hex.EncodeToString(sum[:]), n)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// remoteRecipe is what was fetched: shown to the person before anything runs.
type remoteRecipe struct {
	url    string
	files  int
	bytes  int
	digest string
	pinned bool // the URL names a commit
}

// loadRemote fetches the recipe of -f and the files it names, renders it with the variables and checks it. Nothing is
// sent to the daemon. The fetch error, when there is one, names the URL and the reason.
func (a *app) loadRemote(ctx context.Context, file string, f recipeFlags) (*recipe.Loaded, *remoteRecipe, error) {
	src, err := parseRecipeURL(file)
	if err != nil {
		return nil, nil, err
	}
	v, err := f.values()
	if err != nil {
		return nil, nil, err
	}
	fetch, cancel := newRecipeFetcher(ctx, src, a.env.Version, a.env.RecipeTransport)
	defer cancel()
	l, err := recipe.Load(fetch, src.name, v)
	if fetch.err != nil {
		return nil, nil, fetch.err
	}
	rr := &remoteRecipe{url: src.String(), files: len(fetch.order), bytes: fetch.bytes, digest: fetch.digest(src.name), pinned: src.pinned}
	if err != nil {
		return nil, rr, usagef("%s: %v", src.String(), err)
	}
	return l, rr, l.Validate()
}
