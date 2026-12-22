package fake_test

import (
	"context"
	"testing"

	"jailops.net/jailops/sdk"
	"jailops.net/jailops/sdk/api"
	"jailops.net/jailops/sdk/fake"
)

// The fake's audit has the check of the processes as a host gives it: not made for a stopped jail, and why.
func TestFakeAuditProcesses(t *testing.T) {
	s := fake.New()
	defer s.Close()
	webProject(s)
	s.SeedImage(api.Image{Metadata: api.ObjectMeta{Name: "img"}})
	c, err := sdk.Connect(context.Background(), sdk.Remote(serve(t, s)), sdk.WithProject("web"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	op, err := c.Jails().Create(ctx, sdk.NewJail("web", api.JailSpec{Image: "img", Storage: "default", Network: []api.NetworkAttach{{Network: "lan"}}}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := op.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	proc := func() api.JailAuditCheck {
		t.Helper()
		a, err := c.Jails().Audit(ctx, "web")
		if err != nil {
			t.Fatal(err)
		}
		for _, ch := range a.Checks {
			if ch.ID == "processes.root" {
				return ch
			}
		}
		t.Fatalf("no processes.root: %+v", a.Checks)
		return api.JailAuditCheck{}
	}
	if ch := proc(); ch.Result != api.AuditInfo || ch.Detail != "not checked: the jail is stopped: the processes of a running jail are read" {
		t.Fatalf("stopped: %+v", ch)
	}
	start, err := c.Jails().Start(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := start.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	if ch := proc(); ch.Result != api.AuditPass || ch.Group != "security" {
		t.Fatalf("running: %+v", ch)
	}
}
