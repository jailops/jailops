package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jailops.net/jailops/sdk/api"
)

// One machine under two host names (hosts/web1 copied to hosts/web3 without changing the URL) is refused in the plan:
// a prune for web3 would delete everything the repository declares for web1 on that machine.
func TestOneMachineUnderTwoHostNamesIsRefused(t *testing.T) {
	e := standardFleet(t)
	mustOK(t, run(t, e, "sync", "--apply"))
	b, err := os.ReadFile(filepath.Join(e.Dir, "hosts/web1/host.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	e.Write("hosts/web3/host.yaml", strings.Replace(string(b), "name: web1", "name: web3", 1))
	for _, args := range [][]string{
		{"sync", "--apply", "--prune", "--force"},
		{"sync", "--apply", "--prune", "--force", "--host", "web3"},
		{"sync"},
	} {
		r := mustFail(t, run(t, e, args...), "hosts web1 and web3 are one machine")
		if strings.Contains(r.out, "ok web3") {
			t.Fatalf("%v applied something:\n%s", args, r.out)
		}
	}
	getJail(t, e.Hosts["web1"], "blog")
}

// adopt --claim takes ownership on the host, and a prune deletes what the fleet owns and the repository does not declare.
// With --out the files land outside the repository, so the claim is refused: nothing is claimed, and the next prune
// deletes nothing that adopt looked at.
func TestAdoptClaimWithOutClaimsNothing(t *testing.T) {
	e := fleetWithoutObjects(t)
	srv := e.Hosts["web1"].Server
	srv.SeedNetwork(api.Network{Metadata: api.ObjectMeta{Name: "legacy"}, Spec: api.NetworkSpec{IPv4: &api.IPv4Net{Subnet: "10.9.0.0/24", Gateway: "10.9.0.1", Range: "10.9.0.10-10.9.0.20"}}})
	review := t.TempDir()
	mustFail(t, run(t, e, "adopt", "--host", "web1", "--claim", "--out", review), "--claim")
	if n, _ := srv.Network("legacy"); n.Metadata.ManagedBy != "" {
		t.Fatalf("adopt --claim --out claimed the network: %q", n.Metadata.ManagedBy)
	}
	r := run(t, e, "sync", "--prune")
	if deletes(r.out, "Network/legacy") {
		t.Fatalf("the next prune deletes what adopt looked at:\n%s", r.out)
	}
	// --out alone writes the files for review and claims nothing
	mustOK(t, run(t, e, "adopt", "--host", "web1", "--out", review))
	if _, err := os.Stat(filepath.Join(review, "hosts/web1/networks/legacy.yaml")); err != nil {
		t.Fatal(err)
	}
	// --out naming the repository itself is the repository: the claim is taken, and the file is there for the next sync
	mustOK(t, run(t, e, "adopt", "--host", "web1", "--claim", "--out", e.Dir))
	if n, _ := srv.Network("legacy"); n.Metadata.ManagedBy != "sync:testfleet" {
		t.Fatalf("not claimed: %q", n.Metadata.ManagedBy)
	}
	r = run(t, e, "sync", "--prune")
	if deletes(r.out, "Network/legacy") {
		t.Fatalf("a claimed object written into the repository is pruned:\n%s", r.out)
	}
}

// deletes reports whether a plan output has a line that deletes ref.
func deletes(out, ref string) bool {
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "delete") && strings.Contains(l, ref) {
			return true
		}
	}
	return false
}
