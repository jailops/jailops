package upgradecheck

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"jailops.net/jailops/internal/backupd"
	"jailops.net/jailops/internal/daemon"
	"jailops.net/jailops/internal/fleet/model"
	"jailops.net/jailops/internal/lifecycle"
	"jailops.net/jailops/internal/service"
	"jailops.net/jailops/internal/state"
	"jailops.net/jailops/internal/store"
	"jailops.net/jailops/internal/validate"
	"jailops.net/jailops/sdk/api"

	"gopkg.in/yaml.v3"
	_ "modernc.org/sqlite"
)

const fixtureRoot = "../store/testdata/upgrade"

// expect is expect.json of a fixture: what the release put into it.
type expect struct {
	Version       string                       `json:"version"`
	OldSchema     bool                         `json:"old_schema"`
	SchemaVersion int                          `json:"schema_version"`
	Objects       map[string]map[string]string `json:"objects"`
	Jails         []string                     `json:"jails"`
	Project       string                       `json:"project"`
}

func versions(t *testing.T) []string {
	t.Helper()
	ents, err := os.ReadDir(fixtureRoot)
	if err != nil {
		t.Fatalf("no upgrade fixtures: %v (scripts/make-upgrade-fixture.sh VERSION makes one)", err)
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() && strings.HasPrefix(e.Name(), "v") {
			out = append(out, e.Name())
		}
	}
	sort.Slice(out, func(i, j int) bool { return semver(out[i]) < semver(out[j]) })
	if len(out) == 0 {
		t.Fatal("no upgrade fixtures")
	}
	return out
}

// semver orders vX.Y.Z as one number.
func semver(v string) int {
	n := 0
	for _, p := range strings.Split(strings.TrimPrefix(v, "v"), ".") {
		i, _ := strconv.Atoi(p)
		n = n*1000 + i
	}
	return n
}

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// tree is every regular file under dir with its bytes: what a second open must leave alone.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		out[rel] = string(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// dropped lists the keys of orig (a stored document) that are missing from now (the same document after the current
// type decoded and wrote it): data the current code does not know and so silently loses. Zero values do not count:
// omitempty writes them back as nothing.
func dropped(orig, now any, path string) []string {
	var out []string
	switch o := orig.(type) {
	case map[string]any:
		n, _ := now.(map[string]any)
		keys := make([]string, 0, len(o))
		for k := range o {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := o[k]
			nv, ok := n[k]
			if !ok {
				if !isZero(v) {
					out = append(out, path+"."+k)
				}
				continue
			}
			out = append(out, dropped(v, nv, path+"."+k)...)
		}
	case []any:
		n, _ := now.([]any)
		for i, v := range o {
			if i >= len(n) {
				if !isZero(v) {
					out = append(out, path+"["+strconv.Itoa(i)+"]")
				}
				continue
			}
			out = append(out, dropped(v, n[i], path+"["+strconv.Itoa(i)+"]")...)
		}
	}
	return out
}

func isZero(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case bool:
		return !x
	case float64:
		return x == 0
	case []any:
		return len(x) == 0
	case map[string]any:
		for _, e := range x {
			if !isZero(e) {
				return false
			}
		}
		return true
	}
	return false
}

func str(v any) string { s, _ := v.(string); return s }

func at(m map[string]any, path ...string) any {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	return cur
}

// keyFields checks, per object, what every release put into the fixture and the current code must still say.
func keyFields(t *testing.T, e expect, kind api.Kind, name string, spec map[string]any) {
	t.Helper()
	bad := func(what string, got any) { t.Errorf("%s %q: %s is %v", kind, name, what, got) }
	switch {
	case kind == api.KindNetwork && name == "lan":
		if at(spec, "ipv4", "subnet") != "10.77.0.0/24" || at(spec, "ipv4", "nat") != true {
			bad("ipv4", at(spec, "ipv4"))
		}
		// the proxy mode of an IPv6 network became the NDP proxy switch (0.8.4); a new release says it directly
		if at(spec, "ipv6", "ndp_proxy") != true {
			bad("ipv6.ndp_proxy (the stored mode was proxy)", at(spec, "ipv6"))
		}
		if _, has := at(spec, "ipv6").(map[string]any)["mode"]; has {
			bad("ipv6.mode (it must be gone)", at(spec, "ipv6"))
		}
	case kind == api.KindNetwork && name == "routed":
		v6, _ := at(spec, "ipv6").(map[string]any)
		if v6 == nil || v6["subnet"] != "2001:db8:78:1::/64" || v6["ndp_proxy"] == true {
			bad("ipv6 (a routed network stays routed)", v6)
		}
		if _, has := v6["mode"]; has {
			bad("ipv6.mode (it must be gone)", v6)
		}
	case kind == api.KindWireGuard:
		if at(spec, "disabled") != true {
			bad("disabled (the stored tunnel was down)", spec)
		}
		if _, has := spec["down"]; has {
			bad("down (it must be gone)", spec)
		}
	case kind == api.KindImage:
		if _, has := spec["aliases"]; has {
			bad("aliases (image aliases are gone)", spec["aliases"])
		}
		if spec["release"] != "15.1-RELEASE" || at(spec, "source", "type") != "pkgbase" {
			bad("release/source", spec)
		}
	case kind == api.KindFirewallPolicy && name == "web-access":
		rules, _ := spec["rules"].([]any)
		if len(rules) == 0 {
			bad("rules", rules)
			return
		}
		r0, _ := rules[0].(map[string]any)
		if r0["action"] != "allow" || r0["direction"] != "in" || !reflect.DeepEqual(r0["ports"], []any{"443"}) || !reflect.DeepEqual(r0["from"], []any{"set:office"}) {
			bad("the first rule", r0)
		}
		// a redirect rule of 0.8.3 and before is not a policy rule any more: it became an exposure of the jails that used it
		if len(rules) != 1 {
			bad("rules (a redirect rule must have left the policy)", rules)
		}
		for _, x := range rules {
			if _, has := x.(map[string]any)["redirect"]; has {
				bad("redirect (it must be gone)", x)
			}
		}
	case kind == api.KindFirewallPolicy && name == "floor":
		if spec["default_in"] != "deny" || spec["default_out"] != "allow" {
			bad("defaults", spec)
		}
	case kind == api.KindAddressSet:
		if a, _ := spec["addresses"].([]any); len(a) != 2 {
			bad("addresses", spec["addresses"])
		}
	case kind == api.KindVolume:
		if spec["uid"] != float64(1001) || spec["gid"] != float64(1001) || spec["mode"] != "0750" || spec["size"] != "10G" {
			bad("volume", spec)
		}
	case kind == api.KindProject:
		if !reflect.DeepEqual(spec["firewall_policies"], []any{"floor"}) || !reflect.DeepEqual(spec["images"], []any{"freebsd-15-1"}) {
			bad("project", spec)
		}
	}
}

func TestUpgradeFromEveryReleaseKeepsTheState(t *testing.T) {
	vs := versions(t)
	if vs[0] != "v0.8.0" {
		t.Fatalf("the oldest fixture is %s: the guarantee covers every release since v0.8.0", vs[0])
	}
	for _, v := range vs {
		v := v
		t.Run(v, func(t *testing.T) {
			src := filepath.Join(fixtureRoot, v)
			var e expect
			readJSON(t, filepath.Join(src, "expect.json"), &e)
			dir := t.TempDir()
			copyTree(t, src, dir)
			t.Run("objects", func(t *testing.T) { objectsOf(t, e, dir) })
			t.Run("jails", func(t *testing.T) { jailsOf(t, e, dir) })
			t.Run("database", func(t *testing.T) { databaseOf(t, e, dir) })
			t.Run("configuration", func(t *testing.T) { configOf(t, dir) })
		})
	}
}

func objectsOf(t *testing.T, e expect, dir string) {
	stateDir := filepath.Join(dir, "state")
	s, err := state.Open(stateDir, state.Options{})
	if err != nil {
		t.Fatalf("the current code does not open the state of %s: %v", e.Version, err)
	}
	if rec := s.Recoveries(); len(rec) != 0 {
		t.Errorf("recoveries: %+v", rec)
	}
	for kind, names := range e.Objects {
		for name, uuid := range names {
			o, err := s.Get(api.Kind(kind), uuid)
			if err != nil {
				t.Errorf("%s %q is lost: %v", kind, name, err)
				continue
			}
			if o.Metadata.Name != name || o.APIVersion != api.APIVersion {
				t.Errorf("%s %q: name %q apiVersion %q", kind, name, o.Metadata.Name, o.APIVersion)
			}
			var spec map[string]any
			if err := json.Unmarshal(o.Spec, &spec); err != nil {
				t.Errorf("%s %q: spec: %v", kind, name, err)
				continue
			}
			// the migrated spec must fit the current type exactly: a field the type does not know is data the
			// current code would lose
			if _, err := model.DecodeSpec(api.Kind(kind), spec); err != nil {
				t.Errorf("%s %q of %s does not fit the current type after the migration: %v", kind, name, e.Version, err)
			}
			keyFields(t, e, api.Kind(kind), name, spec)
		}
	}
	fw := s.TakeMigratedForwards()
	wantFw := 0
	if e.OldSchema {
		wantFw = 1 // the redirect rule of the policy
	}
	if len(fw) != wantFw {
		t.Errorf("migrated forwards: %d, want %d: %+v", len(fw), wantFw, fw)
	}
	// the forwards stay recorded on disk until the service has written them to their jails: a restart in between
	// loses nothing. The service says so with ForwardsApplied.
	if _, err := os.Stat(filepath.Join(stateDir, "migrated-forwards.json")); (err == nil) != (wantFw > 0) {
		t.Errorf("the record of the pending forwards: %v (pending %d)", err, wantFw)
	}
	if err := s.ForwardsApplied(); err != nil {
		t.Fatal(err)
	}
	first := tree(t, stateDir)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// a second open changes nothing: the migration wrote its result once
	s2, err := state.Open(stateDir, state.Options{})
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	if again := s2.TakeMigratedForwards(); len(again) != 0 {
		t.Errorf("the second open migrated forwards again: %+v", again)
	}
	_ = s2.Close()
	second := tree(t, stateDir)
	delete(first, ".lock")
	delete(second, ".lock")
	if !reflect.DeepEqual(first, second) {
		for k := range first {
			if first[k] != second[k] {
				t.Errorf("the second open rewrote %s", k)
			}
		}
	}
}

func jailsOf(t *testing.T, e expect, dir string) {
	for _, name := range e.Jails {
		base := filepath.Join(dir, "jails", e.Project, name)
		raw, err := os.ReadFile(filepath.Join(base, "spec.json"))
		if err != nil {
			t.Fatal(err)
		}
		rec, err := lifecycle.DecodeRecord(raw)
		if err != nil {
			t.Fatalf("jail %s: the current code cannot read the spec.json of %s: %v", name, e.Version, err)
		}
		if rec.Metadata.Name != name || rec.Metadata.Project != e.Project || rec.Metadata.UUID == "" {
			t.Errorf("jail %s: metadata %+v", name, rec.Metadata)
		}
		// the image reference of a record is what upgrades, updates and restores resolve: it must parse with the
		// current grammar ("name" or "name#gN"), whatever the release wrote
		if _, err := validate.ParseImageRef(rec.Spec.Image); err != nil {
			t.Errorf("jail %s of %s: image %q is not a reference the current code accepts: %v", name, e.Version, rec.Spec.Image, err)
		}
		if len(rec.Spec.Network) == 0 || rec.Spec.Network[0].Network != "lan" || rec.Spec.Network[0].IPv4 == "" {
			t.Errorf("jail %s: network %+v", name, rec.Spec.Network)
		}
		if len(rec.Spec.Firewall.Policies) == 0 || !rec.Spec.Boot.Autostart {
			t.Errorf("jail %s: firewall %+v boot %+v", name, rec.Spec.Firewall, rec.Spec.Boot)
		}
		if name == "web" {
			if len(rec.Spec.Volumes) != 1 || rec.Spec.Volumes[0].Name != "data" || rec.Spec.Volumes[0].Mount != "/srv/data" {
				t.Errorf("jail web: volumes %+v", rec.Spec.Volumes)
			}
			// a proxy device of 0.8.3 and before is an IPv4 entry of the exposure now, with the same host port
			if len(rec.Spec.Expose) != 1 {
				t.Fatalf("jail web: expose %+v", rec.Spec.Expose)
			}
			x := rec.Spec.Expose[0]
			if e.OldSchema {
				if x.HostPort != 8080 || !reflect.DeepEqual(x.Families, []string{"4"}) || !reflect.DeepEqual(x.Ports, []string{"80"}) {
					t.Errorf("jail web: the proxy device became %+v", x)
				}
			} else if !reflect.DeepEqual(x.Ports, []string{"80", "443"}) || !reflect.DeepEqual(x.Families, []string{"4", "6"}) {
				t.Errorf("jail web: expose %+v", x)
			}
		}
		// nothing the record held may be dropped by reading it with the current type
		var orig map[string]any
		if err := json.Unmarshal(raw, &orig); err != nil {
			t.Fatal(err)
		}
		// the conversion of a stored proxy device and the drop of the layout (a jail is one root of its own; that a jail
		// has the old root layout, its datasets say: TestADaemonOnAHostWithUnsupportedLayoutJails) are the intended
		// rewrites
		var conv map[string]any
		if err := json.Unmarshal(mustMarshal(t, rec), &conv); err != nil {
			t.Fatal(err)
		}
		if spec, ok := orig["spec"].(map[string]any); ok {
			delete(spec, "proxy")
			delete(spec, "layout")
		}
		if lost := dropped(orig, conv, ""); len(lost) != 0 {
			t.Errorf("jail %s of %s: the current type drops %v", name, e.Version, lost)
		}
		// bundle.json
		braw, err := os.ReadFile(filepath.Join(base, "bundle.json"))
		if err != nil {
			t.Fatal(err)
		}
		bd, err := lifecycle.DecodeBundle(braw)
		if err != nil {
			t.Fatalf("jail %s: bundle.json of %s: %v", name, e.Version, err)
		}
		if bd.Metadata.Name != name || bd.Image.Name != "freebsd-15-1#g1" || bd.Image.Generation != 1 || bd.Spec.Image == "" {
			t.Errorf("jail %s: bundle %+v", name, bd)
		}
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func databaseOf(t *testing.T, e expect, dir string) {
	ctx := context.Background()
	path := filepath.Join(dir, "data", "jailops.db")
	latest := latestSchema(t)
	db, err := store.Open(path, store.Options{})
	if err != nil {
		t.Fatalf("the current code does not open the database of %s: %v", e.Version, err)
	}
	v, err := db.Version(ctx)
	if err != nil || v != latest {
		t.Errorf("schema version after the open: %d (%v), want %d", v, err, latest)
	}
	users, err := db.Users.List(ctx)
	if err != nil || len(users) != 1 || users[0].Name != "admin" || !users[0].Global {
		t.Errorf("users: %v %+v", err, users)
	}
	tokens, err := db.Tokens.List(ctx)
	if err != nil || len(tokens) != 1 || tokens[0].Name != "ci" {
		t.Errorf("tokens: %v %+v", err, tokens)
	}
	entries, err := db.Audit.List(ctx, store.AuditFilter{})
	if err != nil || len(entries) != 1 || entries[0].Object != "web" {
		t.Errorf("audit: %v %+v", err, entries)
	}
	if h, err := db.Meta.Get(ctx, "host_uuid"); err != nil || h != "00000000-0000-4000-8000-0000000000a1" {
		t.Errorf("meta host_uuid: %q %v", h, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	// a second open is idempotent
	db2, err := store.Open(path, store.Options{})
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	if v2, _ := db2.Version(ctx); v2 != latest {
		t.Errorf("schema version after the second open: %d", v2)
	}
	_ = db2.Close()
}

func latestSchema(t *testing.T) int {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "fresh.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	v, err := db.Version(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func configOf(t *testing.T, dir string) {
	cfg := filepath.Join(dir, "config")
	// every key of the daemon's configuration in the release, and the file it ships: the daemon refuses unknown keys,
	// so a key removed without a conversion would stop the daemon after the upgrade
	kb, err := os.ReadFile(filepath.Join(cfg, "jailopsd-keys.txt"))
	if err != nil {
		t.Fatal(err)
	}
	tree := map[string]any{}
	var paths []string
	for _, p := range strings.Fields(string(kb)) {
		paths = append(paths, p)
	}
	isInterior := func(p string) bool {
		for _, q := range paths {
			if strings.HasPrefix(q, p+".") {
				return true
			}
		}
		return false
	}
	for _, p := range paths {
		parts := strings.Split(p, ".")
		cur := tree
		for i, part := range parts {
			if i == len(parts)-1 {
				if !isInterior(p) {
					cur[part] = nil // null: no value, but the key is read
				} else if _, ok := cur[part]; !ok {
					cur[part] = map[string]any{}
				}
				break
			}
			next, ok := cur[part].(map[string]any)
			if !ok {
				next = map[string]any{}
				cur[part] = next
			}
			cur = next
		}
	}
	yb, err := yaml.Marshal(tree)
	if err != nil {
		t.Fatal(err)
	}
	if err := knownKeys(yb); err != nil {
		t.Errorf("the daemon does not know a key the release knew: %v\n%s", err, yb)
	}
	if b, err := os.ReadFile(filepath.Join(cfg, "jailopsd.yaml")); err == nil {
		if err := knownKeys(b); err != nil {
			t.Errorf("the daemon does not know a key of jailopsd.yaml of the release: %v", err)
		}
	}
	if p := filepath.Join(cfg, "backupd.yaml"); fileExists(p) {
		if _, err := backupd.LoadConfig(p); err != nil && strings.Contains(err.Error(), "field") && strings.Contains(err.Error(), "not found") {
			t.Errorf("jailops-backupd does not accept backupd.yaml of the release: %v", err)
		}
	}
}

// knownKeys reads a daemon configuration the way the daemon does (an unknown key is an error) without the checks of the
// values: only the keys are under test here.
func knownKeys(b []byte) error {
	b, err := daemon.UpgradeConfig(b)
	if err != nil {
		return err
	}
	var c daemon.Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestADatabaseNewerThanTheBinaryIsRefused(t *testing.T) {
	src := filepath.Join(fixtureRoot, versions(t)[0], "data", "jailops.db")
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "jailops.db")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	// a newer binary migrated it, then the old binary is started again
	db, err := store.Open(path, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	bumpUserVersion(t, path, latestSchema(t)+1)
	_, err = store.Open(path, store.Options{})
	var ae *api.Error
	if !errors.As(err, &ae) || ae.Code != api.CodeVersionSkew {
		t.Fatalf("a database newer than the binary: %v, want version_skew", err)
	}
	// the refusal leaves the schema and the rows as they were (opening a SQLite file may touch its header)
	ro, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	var ver, users int
	if err := ro.QueryRow("PRAGMA user_version").Scan(&ver); err != nil || ver != latestSchema(t)+1 {
		t.Errorf("schema version after the refusal: %d %v", ver, err)
	}
	if err := ro.QueryRow("SELECT count(*) FROM users").Scan(&users); err != nil || users != 1 {
		t.Errorf("users after the refusal: %d %v", users, err)
	}
}

func TestAnObjectNewerThanTheBinaryIsRefused(t *testing.T) {
	dir := t.TempDir()
	copyTree(t, filepath.Join(fixtureRoot, versions(t)[0]), dir)
	files, _ := filepath.Glob(filepath.Join(dir, "state", "objects", "Network", "*.json"))
	if len(files) == 0 {
		t.Fatal("no network in the fixture")
	}
	b, _ := os.ReadFile(files[0])
	b = bytes.Replace(b, []byte(`"apiVersion": "`+api.APIVersion+`"`), []byte(`"apiVersion": "jailops/v99"`), 1)
	if err := os.WriteFile(files[0], b, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := state.Open(filepath.Join(dir, "state"), state.Options{})
	if err == nil {
		_ = s.Close()
		t.Fatal("a state directory with an object of a newer apiVersion opened")
	}
	var ae *api.Error
	if !errors.As(err, &ae) && !strings.Contains(err.Error(), "newer") {
		t.Fatalf("the refusal does not say the object is newer: %v", err)
	}
}

// Every release tag from v0.8.0 on that is older than the version in version.txt has a fixture: the release pull request of
// the next release adds the fixture of the tag before it, and adding one is one command (scripts/make-upgrade-fixture.sh). The
// newest tag is the version of master after its release and is not asked for yet. A copy of the source without a git
// repository (a tarball, the FreeBSD VM job) and a local clone without tags (shallow) skip; in CI (CI or GITHUB_ACTIONS
// set) a git checkout without tags, or whose git fails, is a failure, so that it cannot make the check pass without
// checking anything: the lint and race jobs fetch the tags (fetch-tags in .github/workflows/ci.yml).
func TestEveryReleaseHasAFixture(t *testing.T) {
	// A source copy without a git repository (no .git at the top of the tree, as version.txt is found) has no tags to
	// read and nothing to check: skip. Where there is one, git failing is no reason to skip: in CI it fails below. The
	// FreeBSD VM job removes the .git of its synced copy, which belongs to another user there (.github/workflows/ci.yml).
	if _, err := os.Stat("../../.git"); errors.Is(err, fs.ErrNotExist) {
		t.Skip("not a git checkout (a source copy has no tags): the fixtures are checked in a git checkout")
	}
	out, err := exec.Command("git", "tag", "--list", "v[0-9]*.[0-9]*.[0-9]*").Output()
	tags := strings.Fields(string(out))
	if err != nil || len(tags) == 0 {
		why := "no release tags to read"
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				err = fmt.Errorf("%v: %s", err, strings.TrimSpace(string(ee.Stderr)))
			}
			why = fmt.Sprintf("%s (git tag: %v)", why, err)
		}
		if os.Getenv("CI") != "" || os.Getenv("GITHUB_ACTIONS") != "" {
			t.Fatalf("%s: git must read the checkout of this job, and the checkout must fetch the tags (actions/checkout with fetch-tags: true)", why)
		}
		t.Skipf("%s: run git fetch --tags to check the fixtures", why)
	}
	cur, err := os.ReadFile("../../version.txt")
	if err != nil {
		t.Fatal(err)
	}
	current := "v" + strings.TrimSpace(string(cur))
	have := map[string]bool{}
	for _, v := range versions(t) {
		have[v] = true
	}
	for _, v := range tags {
		if semver(v) >= semver("v0.8.0") && semver(v) < semver(current) && !have[v] {
			t.Errorf("release %s has no upgrade fixture: run scripts/make-upgrade-fixture.sh %s and commit internal/store/testdata/upgrade/%s", v, v, v)
		}
	}
}

// bumpUserVersion makes the schema version of a database v, as a newer release's migrations leave it.
func bumpUserVersion(t *testing.T, path string, v int) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?_pragma=journal_mode(DELETE)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("PRAGMA user_version = " + strconv.Itoa(v)); err != nil {
		t.Fatal(err)
	}
}

// The nightly run of the upgrade on a real machine exists, parses, runs on a schedule and on demand, and pins the actions it
// uses to commits (docs/ci-supply-chain.md); the script it runs is shell that parses.
func TestTheNightlyUpgradeRunIsWired(t *testing.T) {
	b, err := os.ReadFile("../../.github/workflows/upgrade-e2e.yml")
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		On   map[string]any `yaml:"on"`
		Jobs map[string]struct {
			Steps []struct {
				Uses string `yaml:"uses"`
				Run  string `yaml:"run"`
				With struct {
					Run string `yaml:"run"`
				} `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(b, &wf); err != nil {
		t.Fatal(err)
	}
	if _, ok := wf.On["schedule"]; !ok {
		t.Error("no schedule")
	}
	if _, ok := wf.On["workflow_dispatch"]; !ok {
		t.Error("no workflow_dispatch")
	}
	if _, ok := wf.On["pull_request"]; ok {
		t.Error("the nightly run must not run on pull requests")
	}
	pinned := regexp.MustCompile(`^[^@]+@[0-9a-f]{40}$`)
	var runsScript bool
	for _, j := range wf.Jobs {
		for _, s := range j.Steps {
			// vmactions/freebsd-vm is the tag ci.yml uses (docs/ci-supply-chain.md)
			if s.Uses != "" && !strings.HasPrefix(s.Uses, "./") && !strings.HasPrefix(s.Uses, "vmactions/freebsd-vm@") && !pinned.MatchString(s.Uses) {
				t.Errorf("%s is not pinned to a commit", s.Uses)
			}
			if strings.Contains(s.With.Run, "scripts/ci-freebsd-upgrade.sh") && strings.Contains(s.With.Run, "-eq 75") {
				runsScript = true
			}
		}
	}
	if !runsScript {
		t.Error("the VM step does not run scripts/ci-freebsd-upgrade.sh and treat exit status 75 as skipped")
	}
}

// TestUpgradeRewritesTheNamesOfThisRelease puts the shapes that releases before the API freeze wrote into a copy of the
// newest fixture (the fixtures themselves stay as the releases made them) and opens it with the current code: the
// names must be converted once, nothing may be lost, and a second open must change nothing.
func TestUpgradeRewritesTheNamesOfThisRelease(t *testing.T) {
	vs := versions(t)
	src := filepath.Join(fixtureRoot, vs[len(vs)-1])
	dir := t.TempDir()
	copyTree(t, src, dir)

	// a jail written with the old names
	specPath := filepath.Join(dir, "jails", "shop", "web", "spec.json")
	var rec map[string]any
	readJSON(t, specPath, &rec)
	spec := rec["spec"].(map[string]any)
	spec["boot"].(map[string]any)["stop_timeout"] = 45
	spec["update"] = map[string]any{"strategy": "manual", "window": "sun 03:00", "healthcheck": "/bin/true"}
	spec["expose"].([]any)[0].(map[string]any)["by"] = "admin"
	spec["expose"].([]any)[0].(map[string]any)["at"] = "2026-01-02T03:04:05Z"
	if err := os.WriteFile(specPath, mustMarshal(t, rec), 0o600); err != nil {
		t.Fatal(err)
	}

	// a profile written with the old keys
	profDir := filepath.Join(dir, "state", "objects", "Profile")
	if err := os.MkdirAll(profDir, 0o750); err != nil {
		t.Fatal(err)
	}
	const profUUID = "00000000-0000-4000-8000-0000000000f1"
	prof := map[string]any{
		"apiVersion": api.APIVersion, "kind": "Profile",
		"metadata": map[string]any{"name": "small", "uuid": profUUID, "project": "host", "scope": "host", "generation": 1,
			"created_at": "2026-01-02T03:04:05Z", "updated_at": "2026-01-02T03:04:05Z"},
		"spec": map[string]any{"config": map[string]any{
			"limits.memory": "512M", "limits.pids": "200", "nic.eth1.network": "lan", "disk.data.mount": "/srv/data",
			"updates.mode": "notify", "zfs.delegation": "true", "boot.stop_timeout": "60", "update.strategy": "rebase", "update.window": "sun 03:00"}},
	}
	if err := os.WriteFile(filepath.Join(profDir, profUUID+".json"), mustMarshal(t, prof), 0o640); err != nil {
		t.Fatal(err)
	}

	// a backup policy written before the state of the host had a schedule of its own
	polDir := filepath.Join(dir, "state", "objects", "BackupPolicy")
	if err := os.MkdirAll(polDir, 0o750); err != nil {
		t.Fatal(err)
	}
	const polUUID = "00000000-0000-4000-8000-0000000000f2"
	pol := map[string]any{
		"apiVersion": api.APIVersion, "kind": "BackupPolicy",
		"metadata": map[string]any{"name": "nightly", "uuid": polUUID, "project": "shop", "scope": "fleet", "generation": 1,
			"created_at": "2026-01-02T03:04:05Z", "updated_at": "2026-01-02T03:04:05Z"},
		"spec": map[string]any{"selector": map[string]any{"all": ""}, "targets": []any{"vault"}, "schedule": "0 2 * * *", "include_state": true,
			"retention": map[string]any{"last": 3}},
	}
	if err := os.WriteFile(filepath.Join(polDir, polUUID+".json"), mustMarshal(t, pol), 0o640); err != nil {
		t.Fatal(err)
	}

	// the histories of updates and image upgrades written with the old names
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(filepath.Join(stateDir, "updates"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stateDir, "image-upgrades"), 0o750); err != nil {
		t.Fatal(err)
	}
	hist := `[{"id":"u1","jail":"web","project":"shop","kind":"os","result":"ok","started":"2026-01-02T03:04:05Z","finished":"2026-01-02T03:05:05Z"},` +
		`{"id":"u2","jail":"web","project":"shop","kind":"packages","result":"failed","started":"2026-01-03T03:04:05Z","finished":"2026-01-03T03:05:05Z"},` +
		`{"id":"u3","jail":"web","project":"shop","kind":"os","result":"rolled_back","started":"2026-01-04T03:04:05Z","finished":"2026-01-04T03:05:05Z"}]`
	runs := `[{"started":"2026-01-02T03:04:05Z","finished":"2026-01-02T03:05:05Z","result":"ok","generation":"g2"}]`
	if err := os.WriteFile(filepath.Join(stateDir, "updates", "shop_web.json"), []byte(hist), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "image-upgrades", "freebsd-15-1.json"), []byte(runs), 0o640); err != nil {
		t.Fatal(err)
	}

	// the jail
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	jr, err := lifecycle.DecodeRecord(raw)
	if err != nil {
		t.Fatalf("the current code cannot read the jail: %v", err)
	}
	if jr.Spec.Boot.StopTimeoutSeconds != 45 || jr.Spec.Update.Mode != api.UpdateModeManual || jr.Spec.Update.Healthcheck != "/bin/true" || len(jr.Spec.Expose) != 1 {
		t.Errorf("the jail after the conversion: boot %+v update %+v expose %+v", jr.Spec.Boot, jr.Spec.Update, jr.Spec.Expose)
	}

	// the profile
	open := func() *state.Store {
		s, err := state.Open(stateDir, state.Options{})
		if err != nil {
			t.Fatalf("the current code does not open the state: %v", err)
		}
		return s
	}
	s := open()
	o, err := s.Get(api.KindProfile, profUUID)
	if err != nil {
		t.Fatalf("the profile is lost: %v", err)
	}
	var ps api.ProfileSpec
	if err := json.Unmarshal(o.Spec, &ps); err != nil {
		t.Fatal(err)
	}
	wantCfg := map[string]string{"resources.memory": "512M", "resources.pids": "200", "network.eth1.network": "lan",
		"volumes.data.mount": "/srv/data", "update.mode": "notify", "zfs_delegation": "true", "boot.stop_timeout_seconds": "60"}
	if !reflect.DeepEqual(ps.Config, wantCfg) {
		t.Errorf("the profile keys after the conversion: %v, want %v", ps.Config, wantCfg)
	}
	// the policy keeps everything but the flag the release dropped, and fits its current type exactly
	po, err := s.Get(api.KindBackupPolicy, polUUID)
	if err != nil {
		t.Fatalf("the backup policy is lost: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(po.Spec))
	dec.DisallowUnknownFields()
	var bps api.BackupPolicySpec
	if err := dec.Decode(&bps); err != nil {
		t.Fatalf("the backup policy does not fit its type: %v (%s)", err, po.Spec)
	}
	if bps.Schedule != "0 2 * * *" || len(bps.Targets) != 1 || bps.Retention.Last != 3 || bps.Selector["all"] != "" {
		t.Errorf("the backup policy after the conversion: %+v", bps)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// the histories, converted twice
	for i := 0; i < 2; i++ {
		if err := service.MigrateHistoryFiles(stateDir); err != nil {
			t.Fatal(err)
		}
	}
	var recs []api.UpdateRecord
	readJSON(t, filepath.Join(stateDir, "updates", "shop_web.json"), &recs)
	if len(recs) != 3 || recs[0].Result != api.UpdateSuccess || recs[1].Result != api.UpdateFailure || recs[2].Result != api.UpdateRolledBack ||
		recs[0].StartedAt.IsZero() || recs[0].FinishedAt.IsZero() || recs[1].Kind != api.UpdateKindPackages {
		t.Errorf("the update history after the conversion: %+v", recs)
	}
	var iruns []api.ImageUpgradeRun
	readJSON(t, filepath.Join(stateDir, "image-upgrades", "freebsd-15-1.json"), &iruns)
	if len(iruns) != 1 || iruns[0].StartedAt.IsZero() || iruns[0].FinishedAt.IsZero() || iruns[0].Result != api.ImageUpgradeRunOK {
		t.Errorf("the image upgrade runs after the conversion: %+v", iruns)
	}

	// a second open and a second conversion change nothing
	first := tree(t, stateDir)
	s2 := open()
	_ = s2.Close()
	if err := service.MigrateHistoryFiles(stateDir); err != nil {
		t.Fatal(err)
	}
	second := tree(t, stateDir)
	delete(first, ".lock")
	delete(second, ".lock")
	if !reflect.DeepEqual(first, second) {
		for k := range first {
			if first[k] != second[k] {
				t.Errorf("the second open rewrote %s", k)
			}
		}
	}
}
