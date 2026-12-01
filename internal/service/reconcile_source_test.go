package service_test

import (
	"context"
	"reflect"
	"testing"

	"jailops.net/jailops/internal/daemon/dtest"
	"jailops.net/jailops/internal/reconcile"
	"jailops.net/jailops/internal/render"
	"jailops.net/jailops/sdk/api"
)

// The reads of one object the reconcile loop does under a lock give what the read of the whole state gives for that
// object: a jail rendered the same way, the networks and the tunnels as they are stored. A jail that is gone is not found,
// and that is no error.
func TestTheReadsOfOneObjectAreTheWholeStatesOwn(t *testing.T) {
	e, s := newEnv(t)
	ctx := as(globalAdmin, dtest.SeedProject)
	op, err := s.CreateJail(ctx, dtest.WebJail("web"))
	if err != nil {
		t.Fatal(err)
	}
	if got := wait(t, s, op); got.Status != api.OpSuccess {
		t.Fatalf("create: %+v\n%s", got, e.Log())
	}
	spec := api.WireGuardSpec{Mode: api.WireGuardServer, Interface: "wg-office", Address: []string{"10.99.0.1/24"}, ListenPort: 51820, AllowedIPs: []string{"10.99.0.0/24"}}
	if _, err := s.CreateWireGuard(as(globalAdmin, ""), api.WireGuard{Metadata: api.ObjectMeta{Name: "office"}, Spec: spec}); err != nil {
		t.Fatalf("%v\n%s", err, e.Log())
	}
	bg := context.Background()
	whole, err := s.Desired(bg)
	if err != nil {
		t.Fatal(err)
	}
	var want reconcile.JailDesired
	for _, j := range whole.Jails {
		if j.Name == dtest.SeedProject+"_web" {
			want = j
		}
	}
	if want.Name == "" || want.Ruleset == "" || len(whole.Networks) == 0 || len(whole.WireGuard) != 1 {
		t.Fatalf("the whole state lacks what the test reads: %+v", whole)
	}
	j, found, err := s.JailDesired(bg, want.Name)
	if err != nil || !found || !reflect.DeepEqual(j, want) {
		t.Fatalf("found %v, err %v:\n%+v\nwant\n%+v", found, err, j, want)
	}
	if _, found, err := s.JailDesired(bg, dtest.SeedProject+"_gone"); found || err != nil {
		t.Fatalf("a jail that is gone: found %v, err %v", found, err)
	}
	// the whole state takes its networks and tunnels from these reads: what they give is checked on its own too
	nets, err := s.NetworksDesired(bg)
	if err != nil || !reflect.DeepEqual(nets, whole.Networks) {
		t.Fatalf("err %v:\n%+v\nwant\n%+v", err, nets, whole.Networks)
	}
	if len(nets) != 1 {
		t.Fatalf("%+v", nets)
	}
	if lan := nets[0]; lan.Name != "lan" || lan.Problem != "" || len(lan.Steps) == 0 || lan.Anchors[render.NetAnchor("lan")] == "" || lan.Allocated == 0 {
		t.Fatalf("the network is not as stored: %+v", nets)
	}
	wgs, err := s.WireGuardDesired(bg)
	if err != nil || !reflect.DeepEqual(wgs, whole.WireGuard) {
		t.Fatalf("err %v:\n%+v\nwant\n%+v", err, wgs, whole.WireGuard)
	}
	if w := wgs[0]; w.Name != "office" || w.Iface != "wg-office" || w.Problem != "" || w.Anchor != "jailops/wg.office" || w.Apply.ListenPort != 51820 {
		t.Fatalf("the tunnel is not as stored: %+v", w)
	}
}
