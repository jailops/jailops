package priv

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"jailops.net/jailops/internal/sys/jailos"
	"jailops.net/jailops/internal/sys/run"
	"jailops.net/jailops/sdk/api"
)

// pkg runs as root and runs package scripts in a chroot of the root it is given, with what it finds there: so `-r`
// never names the root of a running jail, and a running jail gets pkg inside it with `-j`.
func TestPkgRefusesTheRootOfARunningJail(t *testing.T) {
	e := newEnv(t)
	ctx := WithAdmin(context.Background(), "a")
	mk := func(proj, name string) string {
		root := filepath.Join(e.cfg.MountBase, "projects", proj, "jails", name, "root")
		if err := os.MkdirAll(filepath.Join(root, "usr", "local"), 0o755); err != nil {
			t.Fatal(err)
		}
		return root
	}
	running := mk("alpha", "web")
	stopped := mk("alpha", "db")
	mustWrite(t, filepath.Join(e.cfg.ConfDir, "alpha_web.conf"), "alpha_web {\n\tpath = \""+running+"\";\n}\n")
	mustWrite(t, filepath.Join(e.cfg.ConfDir, "alpha_db.conf"), "alpha_db {\n\tpath = \""+stopped+"\";\n}\n")
	e.jails.Put(jailos.Jail{Name: "alpha_web", Path: running})
	e.runner.On("/usr/sbin/pkg", []string{run.RestArgs}, "ok\n")
	runPkg := func(args ...string) error {
		_, err := e.local.Runner().Run(ctx, run.Cmd{Name: "pkg", Args: args})
		return err
	}

	// a root nobody runs in
	if err := runPkg("-r", stopped, "install", "-y", "nginx"); err != nil {
		t.Errorf("a stopped jail's root: %v", err)
	}
	// the root of a running managed jail itself is upgraded while it runs; a path below it, or the root spelled through
	// a link, is refused
	if err := runPkg("-o", "ABI=FreeBSD:15:amd64", "-r", running, "update", "-q"); err != nil {
		t.Errorf("the root of a running jail: %v", err)
	}
	link := filepath.Join(e.cfg.MountBase, "projects", "alpha", "jails", "alias")
	if err := os.Symlink(filepath.Dir(running), link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{running + "/usr/local", running + "/./usr", filepath.Join(link, "root")} {
		err := runPkg("-r", p, "install", "-y", "nginx")
		if !api.IsCode(err, api.CodeForbidden) {
			t.Errorf("pkg -r %s: %v (want forbidden)", p, err)
		}
	}
	if err := runPkg("-r", running+"/../../../../../..", "install", "-y", "nginx"); !api.IsCode(err, api.CodeForbidden) {
		t.Errorf("with ..: %v", err)
	}
	// -o first does not hide the root from the check
	if err := runPkg("-o", "ABI=FreeBSD:15:amd64", "-r", running+"/usr", "update", "-q"); !api.IsCode(err, api.CodeForbidden) {
		t.Errorf("-o before -r: %v", err)
	}

	// -j: a running jail of JailOps, with none of the root's options
	if err := runPkg("-j", "alpha_web", "upgrade", "-n"); err != nil {
		t.Errorf("pkg -j of a running jail: %v", err)
	}
	if err := runPkg("-j", "alpha_db", "upgrade", "-n"); !api.IsCode(err, api.CodeInvalid) {
		t.Errorf("pkg -j of a stopped jail: %v (want invalid)", err)
	}
	if err := runPkg("-j", "alpha_none", "upgrade", "-n"); !api.IsCode(err, api.CodeForbidden) {
		t.Errorf("pkg -j of a jail JailOps does not manage: %v (want forbidden)", err)
	}
	if err := runPkg("-j", "web", "upgrade", "-n"); !api.IsCode(err, api.CodeInvalid) {
		t.Errorf("pkg -j with a bare name: %v (want invalid)", err)
	}
	if err := runPkg("-j", "alpha_web", "-o", "REPOS_DIR="+e.cfg.StateDir, "update", "-q"); !api.IsCode(err, api.CodeForbidden) {
		t.Errorf("pkg -j with REPOS_DIR: %v (want forbidden)", err)
	}
	// the host's ABI names no root
	if err := runPkg("config", "abi"); err != nil {
		t.Errorf("pkg config abi: %v", err)
	}
	// one target, not none and not two
	if err := runPkg("update", "-q"); !api.IsCode(err, api.CodeInvalid) {
		t.Errorf("no target: %v", err)
	}
	if err := runPkg("-j", "alpha_web", "-r", stopped, "update", "-q"); !api.IsCode(err, api.CodeInvalid) {
		t.Errorf("two targets: %v", err)
	}
}

// pkg -r runs as root of the host on the paths of the root it is given, and package scripts run on the host. So a root
// is one of the places the helper itself lays out, never a path below or beside one (a directory inside a jail's tree,
// a volume, a jail's container), and package scripts run only where nothing a tenant wrote can be: an image being built
// and a jail root no jail has run in yet.
func TestPkgRootIsAPlaceTheHelperKnows(t *testing.T) {
	e := newEnv(t)
	ctx := WithAdmin(context.Background(), "a")
	m := e.cfg.MountBase
	container := filepath.Join(m, "projects", "alpha", "jails", "db")
	root := filepath.Join(container, "root")
	staging := filepath.Join(m, "images", "freebsd-15-2", "staging-g3")
	scratch := filepath.Join(container, ".upgrade-1700000000-check1", "scratch")
	volume := filepath.Join(m, "projects", "alpha", "volumes", "data")
	gen := filepath.Join(m, "images", "freebsd-15-2", "g2")
	for _, d := range []string{filepath.Join(root, "srv"), staging, scratch, volume, gen} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(e.cfg.ConfDir, "alpha_db.conf"), "alpha_db {\n\tpath = \""+root+"\";\n}\n")
	e.runner.On("/usr/sbin/pkg", []string{run.RestArgs}, "ok\n")
	ran := func(args ...string) ([]string, error) {
		n := len(e.runner.Calls())
		_, err := e.local.Runner().Run(ctx, run.Cmd{Name: "pkg", Args: args})
		if err != nil || len(e.runner.Calls()) == n {
			return nil, err
		}
		return e.runner.Calls()[len(e.runner.Calls())-1].Cmd.Args, nil
	}
	for _, p := range []string{filepath.Join(root, "srv"), volume, container, gen, filepath.Dir(scratch), filepath.Join(m, "projects", "alpha")} {
		if _, err := ran("-r", p, "install", "-y", "nginx"); !api.IsCode(err, api.CodeForbidden) {
			t.Errorf("pkg -r %s: %v (want forbidden)", p, err)
		}
	}
	for _, tc := range []struct {
		root    string
		scripts bool
	}{{staging, true}, {root, false}, {scratch, false}} {
		argv, err := ran("-r", tc.root, "install", "-y", "nginx")
		if err != nil {
			t.Errorf("pkg -r %s: %v", tc.root, err)
			continue
		}
		if got := !slices.Contains(argv, "RUN_SCRIPTS=false"); got != tc.scripts {
			t.Errorf("pkg -r %s: package scripts run = %v, want %v (%q)", tc.root, got, tc.scripts, argv)
		}
	}
}

// The place of a root is decided by where it resolves to: an image build root or an upgrade's scratch root that is a
// link to a jail's root or a volume is refused, and runs no package script.
func TestPkgRootThatIsALinkIsRefused(t *testing.T) {
	e := newEnv(t)
	ctx := WithAdmin(context.Background(), "a")
	m := e.cfg.MountBase
	root := filepath.Join(m, "projects", "alpha", "jails", "db", "root")
	vol := filepath.Join(m, "projects", "alpha", "volumes", "data")
	for _, d := range []string{root, vol, filepath.Join(m, "images", "x"), filepath.Join(m, "projects", "alpha", "jails", "db", ".upgrade-1")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	staging := filepath.Join(m, "images", "x", "staging-g1")
	scratch := filepath.Join(m, "projects", "alpha", "jails", "db", ".upgrade-1", "scratch")
	if err := os.Symlink(root, staging); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(vol, scratch); err != nil {
		t.Fatal(err)
	}
	e.runner.On("/usr/sbin/pkg", []string{run.RestArgs}, "ok\n")
	for _, p := range []string{staging, scratch} {
		for _, sub := range [][]string{{"query", "%n"}, {"install", "-y", "nginx"}} {
			if _, err := e.local.Runner().Run(ctx, run.Cmd{Name: "pkg", Args: append([]string{"-r", p}, sub...)}); !api.IsCode(err, api.CodeForbidden) {
				t.Errorf("pkg -r %s %s (a link): %v (want forbidden)", p, sub[0], err)
			}
		}
	}
	l := &Local{cfg: e.cfg}
	argv, cleanup, err := l.hardenPkgRoot(ctx, []string{"pkg", "-r", staging, "install", "-y", "x"})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if !slices.Contains(argv, "RUN_SCRIPTS=false") {
		t.Errorf("a linked image build root runs package scripts: %q", argv)
	}
}
