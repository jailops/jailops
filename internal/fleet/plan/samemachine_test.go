package plan

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"jailops.net/jailops/internal/fleet/config"
	"jailops.net/jailops/sdk"
	"jailops.net/jailops/sdk/fake"
)

// probeConnector connects the hosts named in up to one in-memory server, and lets every other host hang until the
// caller gives up.
type probeConnector struct {
	url string
	up  map[string]bool
}

func (c probeConnector) Connect(ctx context.Context, h *config.Host) (*sdk.Client, error) {
	if !c.up[h.Name] {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return sdk.Connect(ctx, sdk.Remote(c.url, sdk.WithRetries(0)))
}

func (probeConnector) Close() {}

// The identity probes of the hosts outside a plan run at once, each for at most probeTimeout: hosts that do not answer
// hold up a plan for another host by one timeout, not one each, and the plan says they were not compared. A host that
// answers with the identity of a planned host still fails it.
func TestSameMachineProbesDoNotWaitForHostsThatAreDown(t *testing.T) {
	srv := fake.New()
	ts := httptest.NewServer(srv)
	t.Cleanup(func() { ts.Close(); srv.Close() })
	defer func(d time.Duration) { probeTimeout = d }(probeTimeout)
	probeTimeout = 300 * time.Millisecond
	hosts := map[string]*config.Host{}
	for _, n := range []string{"web1", "down1", "down2", "down3", "down4"} {
		hosts[n] = &config.Host{Name: n}
	}
	run := func(up map[string]bool) ([]HostError, []string, time.Duration) {
		s := NewSession(&config.Fleet{Hosts: hosts}, probeConnector{url: ts.URL, up: up}, nil)
		id, err := s.HostUUID(context.Background(), "web1")
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		errs, warns := sameMachine(context.Background(), s, &Plan{Hosts: []string{"web1"}, HostUUIDs: map[string]string{"web1": id}})
		return errs, warns, time.Since(start)
	}
	errs, warns, took := run(map[string]bool{"web1": true})
	if len(errs) != 0 || len(warns) != 4 || !strings.Contains(warns[0], "host down1 did not tell its identity") {
		t.Fatalf("errors %v, warnings %q", errs, warns)
	}
	if took > 3*probeTimeout {
		t.Fatalf("four hosts that are down held the plan up for %s (the timeout of one is %s)", took, probeTimeout)
	}
	// down1 is the same machine as web1 under another name
	errs, warns, _ = run(map[string]bool{"web1": true, "down1": true})
	if len(errs) != 1 || !strings.Contains(errs[0].Err.Error(), "hosts down1 and web1 are one machine") || len(warns) != 3 {
		t.Fatalf("errors %v, warnings %q", errs, warns)
	}
}
