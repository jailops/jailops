package server_test

import (
	"bytes"
	"encoding/base64"
	"io"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"

	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/sdk"
	"jailops.net/jailops/sdk/api"
)

// sealTo seals a value for the jails of the seeded project.
func sealTo(t *testing.T, recipient, secret string) string {
	return sealToAs(t, recipient, string(api.SealedPlaintext(dtest.SeedProject, secret)), false)
}

// sealToAs seals a plaintext as it is, like the fleet tool does (armored) or as a plain binary age file.
func sealToAs(t *testing.T, recipient, secret string, armored bool) string {
	t.Helper()
	r, err := age.ParseX25519Recipient(recipient)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	var out io.Writer = &buf
	var aw io.WriteCloser
	if armored {
		aw = armor.NewWriter(&buf)
		out = aw
	}
	w, err := age.Encrypt(out, r)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte(secret))
	w.Close()
	if aw != nil {
		aw.Close()
	}
	return "sealed:age:" + base64.StdEncoding.EncodeToString(buf.Bytes())
}

// A sealed environment value is stored and returned sealed, and opened only for a process the host starts in the jail.
func TestSealedEnvIsOpenedOnlyForExec(t *testing.T) {
	e := seeded(t)
	c := ctxT(t)
	info, err := e.Admin.Info(c)
	if err != nil {
		t.Fatal(err)
	}
	if info.SecretsRecipient == "" {
		t.Fatal("the host publishes no recipient")
	}
	has := false
	for _, x := range info.APIExtensions {
		has = has || x == "sealed_secrets_project"
	}
	if !has || slices.Contains(info.APIExtensions, "sealed_secrets") {
		t.Fatalf("extensions %v", info.APIExtensions)
	}
	sealed := sealToAs(t, info.SecretsRecipient, string(api.SealedPlaintext(dtest.SeedProject, "hunter2")), true) // the fleet tool's format
	sp := webSpec()
	sp.Network = []api.NetworkAttach{{Network: "lan"}}
	sp.Env = map[string]string{"DB_PASSWORD": sealed, "MODE": "prod"}
	op, err := e.Admin.Jails().Create(c, sdk.NewJail("sec", sp))
	if err != nil {
		t.Fatal(err)
	}
	j, err := op.Wait(c)
	if err != nil {
		t.Fatalf("%v\n%s", err, e.Log())
	}
	if j.Spec.Env["DB_PASSWORD"] != sealed {
		t.Fatalf("the API returned %q", j.Spec.Env["DB_PASSWORD"])
	}
	if strings.Contains(e.Log(), "hunter2") {
		t.Fatal("the secret reached the log")
	}
	so, _ := e.Admin.Jails().Start(c, "sec")
	if _, err := so.Wait(c); err != nil {
		t.Fatal(err)
	}
	s, err := e.Admin.Jails().Exec(c, "sec", []string{"echo", "x"}, sdk.ExecOptions{Env: []string{"MODE=dev"}})
	if err != nil {
		t.Fatal(err)
	}
	drain(s)
	calls := e.FakeExec.Calls()
	env := strings.Join(calls[len(calls)-1].Opts.Env, "\n")
	if !strings.Contains(env, "DB_PASSWORD=hunter2") {
		t.Fatalf("the process did not get the secret: %q", env)
	}
	if !(strings.Index(env, "MODE=prod") < strings.Index(env, "MODE=dev")) {
		t.Fatalf("a caller's value must come after the jail's so that it wins: %q", env)
	}
}

func TestSealedEnvForAnotherHostIsRefused(t *testing.T) {
	e := seeded(t)
	c := ctxT(t)
	other, _ := age.GenerateX25519Identity()
	sp := webSpec()
	sp.Network = []api.NetworkAttach{{Network: "lan"}}
	sp.Env = map[string]string{"X": sealTo(t, other.Recipient().String(), "nope")}
	if _, err := e.Admin.Jails().Create(c, sdk.NewJail("bad", sp)); !api.IsCode(err, api.CodeInvalid) {
		t.Fatalf("a value sealed to another host was accepted: %v", err)
	}
	// a plain binary age file is accepted as well
	sp.Env = map[string]string{"X": sealTo(t, mustInfo(t, e).SecretsRecipient, "ok")}
	op, err := e.Admin.Jails().Create(c, sdk.NewJail("plain", sp))
	if err != nil {
		t.Fatalf("a binary sealed value was refused: %v", err)
	}
	if _, err := op.Wait(c); err != nil {
		t.Fatal(err)
	}
	sp.Env = map[string]string{"X": "sealed:age:not-base64!"}
	if _, err := e.Admin.Jails().Create(c, sdk.NewJail("bad", sp)); !api.IsCode(err, api.CodeInvalid) {
		t.Fatalf("garbage was accepted: %v", err)
	}
}

func mustInfo(t *testing.T, e *dtest.Env) api.ServerInfo {
	t.Helper()
	i, err := e.Admin.Info(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// A sealed value opens only in a jail of the project it names: a project admin who copies a ciphertext into a jail of
// their own project, one that names another project or none, is refused when the spec is written. A value for a host
// profile names "host" and opens in a jail of any project.
func TestSealedValueOpensOnlyInItsProject(t *testing.T) {
	e, _, beta := twoProjects(t)
	c := ctxT(t)
	rcpt := mustInfo(t, e).SecretsRecipient
	for name, v := range map[string]string{
		"another project": sealToAs(t, rcpt, string(api.SealedPlaintext(dtest.SeedProject, "alpha-only")), true),
		"no project":      sealToAs(t, rcpt, "alpha-only", true),
	} {
		sp := webSpecIn("beta")
		sp.Env = map[string]string{"X": v}
		_, err := beta.Jails().Create(c, sdk.NewJail("mine", sp))
		if !api.IsCode(err, api.CodeInvalid) {
			t.Fatalf("%s: a value sealed for another project was accepted: %v", name, err)
		}
		if strings.Contains(err.Error(), dtest.SeedProject) {
			t.Fatalf("%s: the refusal names the other project: %v", name, err)
		}
	}

	// its own project's value, and a host profile's value, open for a process in the jail
	if _, err := e.Admin.Project(api.HostProfileProject).Profiles().Create(c, api.Profile{Metadata: api.ObjectMeta{Name: "shared"},
		Spec: api.ProfileSpec{Config: map[string]string{"env.SHARED": sealToAs(t, rcpt, string(api.SealedPlaintext(api.HostProfileProject, "for-all")), false)}}}); err != nil {
		t.Fatal(err)
	}
	sp := webSpecIn("beta")
	sp.Profiles = []string{"shared"}
	sp.Env = map[string]string{"X": sealToAs(t, rcpt, string(api.SealedPlaintext("beta", "beta-value")), true)}
	startJailIn(t, beta, sdk.NewJail("mine", sp))
	s, err := beta.Jails().Exec(c, "mine", []string{"true"}, sdk.ExecOptions{})
	if err != nil {
		t.Fatal(err)
	}
	drain(s)
	calls := e.FakeExec.Calls()
	env := calls[len(calls)-1].Opts.Env
	if !slices.Contains(env, "X=beta-value") || !slices.Contains(env, "SHARED=for-all") {
		t.Fatalf("env %q", env)
	}
}
