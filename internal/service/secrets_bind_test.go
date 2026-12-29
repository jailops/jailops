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
	if _, err := e.Admin.Project(api.HostProfileProject).Profiles().Create(c, api.Profile{Metadata: api.ObjectMeta{Name: "shared"},
		Spec: api.ProfileSpec{Config: map[string]string{"env.HOSTV": sealedRaw(t, rcpt, "host-old")}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Admin.Profiles().Create(c, api.Profile{Metadata: api.ObjectMeta{Name: "own"},
		Spec: api.ProfileSpec{Config: map[string]string{"env.PROFV": sealedRaw(t, rcpt, "profile-old")}}}); err != nil {
		t.Fatal(err)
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
