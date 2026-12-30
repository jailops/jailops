package service_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"

	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/service"
	"jailops.net/jailops/sdk"
	"jailops.net/jailops/sdk/api"
)

// sealedRaw seals a plaintext as it is: a value of a release before sealed values named their project.
func sealedRaw(t *testing.T, recipient, plaintext string) string {
	t.Helper()
	r, err := age.ParseX25519Recipient(recipient)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, r)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte(plaintext))
	w.Close()
	return api.SealedPrefix + base64.StdEncoding.EncodeToString(buf.Bytes())
}

// The sealed values an upgrade finds are bound, at the first start, to the project they are stored in (a jail's, a
// profile's, "host" for a host profile), and keep working. A value that names no project and is stored after that is
// not bound by a later start: it is refused when it is used.
func TestStoredSealedValuesAreBoundOnce(t *testing.T) {
	e := dtest.New(t, dtest.Options{})
	e.Seed()
	s := e.D.Service()
	c := context.Background()
	info, err := e.Admin.Info(c)
	if err != nil {
		t.Fatal(err)
	}
	rcpt := info.SecretsRecipient
	// the profiles as an earlier release stored them: labels of their own and of jailops-sync, and a value that names no
	// project (which the API refuses now)
	labels := map[string]string{"role": "web", "sync.jailops.net/hash": "abc123"}
	for _, pr := range []struct{ project, name, key, value string }{
		{api.HostProfileProject, "shared", "env.HOSTV", "host-old"}, {dtest.SeedProject, "own", "env.PROFV", "profile-old"}} {
		if _, err := e.Admin.Project(pr.project).Profiles().Create(c, api.Profile{Metadata: api.ObjectMeta{Name: pr.name, Labels: labels},
			Spec: api.ProfileSpec{Config: map[string]string{"resources.memory": "1G"}}}); err != nil {
			t.Fatal(err)
		}
		if err := service.SetProfileRaw(s, pr.project, pr.name, api.ProfileSpec{Config: map[string]string{pr.key: sealedRaw(t, rcpt, pr.value)}}); err != nil {
			t.Fatal(err)
		}
	}
	startJail(t, e, s, dtest.SeedProject, dtest.WebJail("web"))
	j, err := s.GetJail(as(globalAdmin, dtest.SeedProject), "web")
	if err != nil {
		t.Fatal(err)
	}
	j.Spec.Profiles = []string{"shared", "own"}
	j.Spec.Env = map[string]string{"OLD": sealedRaw(t, rcpt, "jail-old")}
	if err := service.WriteJailRecord(s, j); err != nil {
		t.Fatal(err)
	}
	if err := service.ForgetSealedBound(s); err != nil {
		t.Fatal(err)
	}
	e.Stop()
	e.Start()

	exec := func() ([]string, error) {
		x, err := e.Admin.Jails().Exec(c, "web", []string{"true"}, sdk.ExecOptions{})
		if err != nil {
			return nil, err
		}
		go io.Copy(io.Discard, x.Stdout())
		if x.Stderr() != nil {
			go io.Copy(io.Discard, x.Stderr())
		}
		x.Wait()
		calls := e.FakeExec.Calls()
		return calls[len(calls)-1].Opts.Env, nil
	}
	env, err := exec()
	if err != nil {
		t.Fatalf("%v\n%s", err, e.Log())
	}
	for _, want := range []string{"OLD=jail-old", "HOSTV=host-old", "PROFV=profile-old"} {
		if !slices.Contains(env, want) {
			t.Fatalf("after the upgrade the process lacks %s: %q", want, env)
		}
	}
	got, err := e.Admin.Jails().Get(c, "web")
	if err != nil || got.Spec.Env["OLD"] == j.Spec.Env["OLD"] {
		t.Fatalf("the stored value was not bound: %v", err)
	}
	for _, project := range []string{api.HostProfileProject, dtest.SeedProject} {
		for pr, err := range e.Admin.Project(project).Profiles().List(c) {
			if err != nil {
				t.Fatal(err)
			}
			if pr.Metadata.Labels["role"] != "web" || pr.Metadata.Labels["sync.jailops.net/hash"] != "abc123" {
				t.Fatalf("profile %s/%s lost its labels: %v", project, pr.Metadata.Name, pr.Metadata.Labels)
			}
		}
	}

	// stored after the first start: a later start leaves it as it is, and it is refused
	j, _ = e.D.Service().GetJail(as(globalAdmin, dtest.SeedProject), "web")
	j.Spec.Env["NEW"] = sealedRaw(t, rcpt, "planted")
	if err := service.WriteJailRecord(e.D.Service(), j); err != nil {
		t.Fatal(err)
	}
	e.Stop()
	e.Start()
	if _, err := exec(); err == nil || !strings.Contains(err.Error(), "names no project") {
		t.Fatalf("a value stored after the first start: %v", err)
	}
}

// A project rename seals the sealed values of its jails and profiles again for the new name: they keep opening in the
// project's jails under its new name.
func TestProjectRenameKeepsSealedValues(t *testing.T) {
	e, s := newEnv(t)
	c := context.Background()
	info, err := e.Admin.Info(c)
	if err != nil {
		t.Fatal(err)
	}
	seal := func(project, v string) string {
		return sealedRaw(t, info.SecretsRecipient, string(api.SealedPlaintext(project, v)))
	}
	alpha := as(globalAdmin, dtest.SeedProject)
	if _, err := s.CreateProfile(alpha, api.Profile{Metadata: api.ObjectMeta{Name: "own"},
		Spec: api.ProfileSpec{Config: map[string]string{"env.PROFV": seal(dtest.SeedProject, "profile-value")}}}); err != nil {
		t.Fatal(err)
	}
	j := dtest.WebJail("web")
	j.Spec.Profiles = []string{"own"}
	j.Spec.Env = map[string]string{"X": seal(dtest.SeedProject, "jail-value")}
	mkJail(t, e, s, alpha, j)
	doRename(t, s)(s.RenameProject(as(globalAdmin, ""), dtest.SeedProject, renameOpts("alfa")))
	renameJailAction(t, e, s, as(globalAdmin, "alfa"), "web", "start")
	x, err := e.Admin.Project("alfa").Jails().Exec(c, "web", []string{"true"}, sdk.ExecOptions{})
	if err != nil {
		t.Fatalf("%v\n%s", err, e.Log())
	}
	go io.Copy(io.Discard, x.Stdout())
	if x.Stderr() != nil {
		go io.Copy(io.Discard, x.Stderr())
	}
	x.Wait()
	calls := e.FakeExec.Calls()
	env := calls[len(calls)-1].Opts.Env
	if !slices.Contains(env, "X=jail-value") || !slices.Contains(env, "PROFV=profile-value") {
		t.Fatalf("env after the rename %q", env)
	}
}

// A profile takes only sealed values it may give: a host profile those that name "host" (it serves every project), a
// project profile those of its project or "host" (the rule of a jail of the project). A value that names no project
// or another one is refused when the profile is written, not when a jail first runs a process with it.
func TestProfileSealedValuesAreCheckedWhenWritten(t *testing.T) {
	e, s := newEnv(t)
	c := context.Background()
	info, err := e.Admin.Info(c)
	if err != nil {
		t.Fatal(err)
	}
	seal := func(project, v string) string {
		if project == "" {
			return sealedRaw(t, info.SecretsRecipient, v)
		}
		return sealedRaw(t, info.SecretsRecipient, string(api.SealedPlaintext(project, v)))
	}
	prof := func(name, value string) api.Profile {
		return api.Profile{Metadata: api.ObjectMeta{Name: name}, Spec: api.ProfileSpec{Config: map[string]string{"env.X": value}}}
	}
	host, alpha := as(globalAdmin, api.HostProfileProject), as(globalAdmin, dtest.SeedProject)
	for _, tc := range []struct {
		ctx   context.Context
		value string
		ok    bool
	}{
		{host, seal(api.HostProfileProject, "v"), true}, {host, seal(dtest.SeedProject, "v"), false}, {host, seal("", "v"), false},
		{alpha, seal(dtest.SeedProject, "v"), true}, {alpha, seal(api.HostProfileProject, "v"), true},
		{alpha, seal("beta", "v"), false}, {alpha, seal("", "v"), false},
	} {
		_, err := s.CreateProfile(tc.ctx, prof("p", tc.value))
		if tc.ok != (err == nil) {
			t.Fatalf("project %s: ok=%v, got %v", service.ProjectFrom(tc.ctx), tc.ok, err)
		}
		if err == nil {
			if err := s.DeleteProfile(tc.ctx, "p", service.AnyGeneration); err != nil {
				t.Fatal(err)
			}
		} else if !api.IsCode(err, api.CodeInvalid) {
			t.Fatalf("%v", err)
		}
	}
	// an update and a patch are checked as well
	if _, err := s.CreateProfile(alpha, prof("p", seal(dtest.SeedProject, "v"))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateProfile(alpha, "p", prof("p", seal("beta", "v")), service.AnyGeneration); !api.IsCode(err, api.CodeInvalid) {
		t.Fatalf("update: %v", err)
	}
	if _, err := s.PatchProfile(alpha, "p", map[string]any{"spec": map[string]any{"config": map[string]any{"env.X": seal("", "v")}}}, service.AnyGeneration); !api.IsCode(err, api.CodeInvalid) {
		t.Fatalf("patch: %v", err)
	}
}

// The value of a sealed secret is bounded, and the project line comes on top: a value at the bound still opens after its
// project is renamed to a longer name.
func TestLargestSealedValueSurvivesAProjectRename(t *testing.T) {
	e, s := newEnv(t)
	c := context.Background()
	info, err := e.Admin.Info(c)
	if err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("v", 64<<10)
	j := dtest.WebJail("web")
	j.Spec.Env = map[string]string{"BIG": sealedRaw(t, info.SecretsRecipient, string(api.SealedPlaintext(dtest.SeedProject, big)))}
	mkJail(t, e, s, as(globalAdmin, dtest.SeedProject), j)
	doRename(t, s)(s.RenameProject(as(globalAdmin, ""), dtest.SeedProject, renameOpts("alpha-with-a-longer-name")))
	renameJailAction(t, e, s, as(globalAdmin, "alpha-with-a-longer-name"), "web", "start")
	x, err := e.Admin.Project("alpha-with-a-longer-name").Jails().Exec(c, "web", []string{"true"}, sdk.ExecOptions{})
	if err != nil {
		t.Fatalf("%v", err)
	}
	go io.Copy(io.Discard, x.Stdout())
	if x.Stderr() != nil {
		go io.Copy(io.Discard, x.Stderr())
	}
	x.Wait()
	calls := e.FakeExec.Calls()
	if !slices.Contains(calls[len(calls)-1].Opts.Env, "BIG="+big) {
		t.Fatal("the largest value did not open after the rename")
	}
}

// When the profiles cannot be read at the start that binds the stored values, nothing is recorded: the next start walks
// them again instead of leaving their values unbound for good.
func TestSealedBindingRetriesWhenProfilesCannotBeRead(t *testing.T) {
	e, s := newEnv(t)
	if err := service.ForgetSealedBound(s); err != nil {
		t.Fatal(err)
	}
	restore := service.FailProfileListing()
	e.Stop()
	e.Start()
	if service.SealedBound(e.D.Service()) {
		t.Fatal("the binding was recorded although the profiles were not read")
	}
	restore()
	e.Stop()
	e.Start()
	if !service.SealedBound(e.D.Service()) {
		t.Fatal("the binding was not recorded once the profiles were read")
	}
}
