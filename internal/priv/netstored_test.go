package priv

import (
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"testing"

	"jailops.net/jailops/internal/sys/ifconfig"
	"jailops.net/jailops/sdk/api"
)

// The daemon cannot have the host put an address on a jail's link, or send the host's traffic for an address into a
// jail, unless the address lies in the subnet of a network JailOps has stored.
func TestEpairAddressesAndRoutesAreOnlyOfStoredNetworks(t *testing.T) {
	e := newEnv(t)
	e.storeLan(t, "10.0.0.0/24")
	ctx := context.Background()
	n := e.local.Net()
	if _, _, err := e.net.EpairCreate(ctx, "jo0"); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"1.1.1.1/32", "8.8.8.8/32", "192.0.2.1/32", "2001:4860:4860::8888/128"} {
		if err := n.AddrAdd(ctx, "jo0a", netip.MustParsePrefix(a)); err == nil {
			t.Errorf("address %s was accepted", a)
		}
	}
	for _, d := range []string{"8.8.8.8/32", "1.1.1.1", "192.0.2.53/32", "2001:4860:4860::8888/128"} {
		if err := n.RouteAdd(ctx, ifconfig.Route{Dest: d, Interface: "jo0a"}); err == nil {
			t.Errorf("route %s was accepted", d)
		}
	}
	for _, a := range []string{"10.0.0.1/32", "fe80::1/64"} {
		if err := n.AddrAdd(ctx, "jo0a", netip.MustParsePrefix(a)); err != nil {
			t.Errorf("address %s refused: %v", a, err)
		}
	}
	if err := n.RouteAdd(ctx, ifconfig.Route{Dest: "10.0.0.7/32", Interface: "jo0a"}); err != nil {
		t.Errorf("a route of a stored network: %v", err)
	}
}

// The NDP proxy's /128 route is for a jail's address inside the prefix of a network with the NDP proxy: not the prefix's
// anycast address, not an address outside, not the router of the segment.
func TestNDPRouteIsForAddressesOfTheProxyPrefixOnly(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if _, _, err := e.net.EpairCreate(ctx, "jo1"); err != nil {
		t.Fatal(err)
	}
	for name, a := range map[string]string{
		"an address outside any prefix": "2001:db8:ffff::1",
		"the anycast address":           "2001:db8:1:2:100::",
		"a global address of someone":   "2a00:1450:4001::1",
	} {
		if err := e.local.NDPRouteAdd(ctx, netip.MustParseAddr(a), "jo1a"); err == nil {
			t.Errorf("%s (%s) was accepted", name, a)
		}
	}
	// the router of the segment: the host's IPv6 default route names it
	e.runner.On("route", []string{"-n", "get", "-inet6", "default"}, "   route to: default\n    gateway: 2001:db8:1:2:100::1%em0\n")
	if err := e.local.NDPRouteAdd(ctx, netip.MustParseAddr("2001:db8:1:2:100::1"), "jo1a"); err == nil {
		t.Error("the default router's address was accepted")
	}
	if err := e.local.NDPRouteAdd(ctx, netip.MustParseAddr("2001:db8:1:2:100::2"), "jo1a"); err != nil {
		t.Errorf("a jail's address inside the proxy prefix: %v", err)
	}
}

// A forward leads to a jail of a stored network, and takes over a privileged port or one a host process listens on only
// when the request carries the admin assertion.
func TestForwardsLeaveTheHostsPortsAlone(t *testing.T) {
	e := newEnv(t)
	e.storeLan(t, "10.20.0.0/24")
	e.runner.On("sockstat", []string{"-46l"}, "USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\nroot sshd 1 5 tcp4 *:2222 *:*\nroot jailopsd 2 6 tcp4 *:39110 *:*\n")
	rule := func(hostPort int, target string) string {
		return "match in on em0 inet proto tcp from any to (em0) port " + itoa(hostPort) + " rdr-to " + target + " port 80\n"
	}
	user := context.Background()
	admin := WithAdmin(context.Background(), "a")
	pf := e.local.PF()
	for name, tc := range map[string]struct {
		ctx    context.Context
		rs     string
		accept bool
	}{
		"a high free port to a jail":           {user, rule(8080, "10.20.0.5"), true},
		"the host's ssh port":                  {user, rule(2222, "10.20.0.5"), false},
		"the console port":                     {user, rule(39110, "10.20.0.5"), false},
		"a privileged port":                    {user, rule(443, "10.20.0.5"), false},
		"a privileged port with the assertion": {admin, rule(443, "10.20.0.5"), true},
		"a target that is no jail's address":   {admin, rule(8080, "198.51.100.77"), false},
		"the host's own address as target":     {admin, rule(8080, "127.0.0.1"), false},
	} {
		err := pf.Load(tc.ctx, "jailops/web/db", tc.rs)
		if tc.accept && err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
		if !tc.accept && err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A stored network is a file the daemon writes. A forged one names no network when its subnet is not one for jails, and
// never lets an address or a route of the host's own traffic onto a jail's link: the host's addresses and segments, its
// default gateway and its resolvers, read from the host itself.
func TestForgedNetworksDoNotTakeTheHostsTraffic(t *testing.T) {
	e := newEnv(t)
	etc := t.TempDir()
	mustWrite(t, filepath.Join(etc, "resolv.conf"), "nameserver 192.0.2.53\n")
	l, err := NewLocal(e.cfg, Deps{ZFS: e.zfs, Jails: e.jails, PF: e.pf, Net: e.net, Runner: e.runner, Etc: etc}, WithoutChown())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	e.net.AddIface(ifconfig.Iface{Name: "em0", Flags: []string{"UP"}, Inet: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/24")}})
	e.runner.On("route", []string{"-n", "get", "-inet", "default"}, "   route to: default\n    gateway: 192.0.2.1\n")
	if _, _, err := e.net.EpairCreate(ctx, "jo0"); err != nil {
		t.Fatal(err)
	}
	forge := func(name, subnet string) {
		b, _ := json.Marshal(map[string]any{"kind": "Network", "metadata": api.ObjectMeta{Name: name, UUID: name + "-uuid"},
			"spec": api.NetworkSpec{Uplink: "em0", IPv4: &api.IPv4Net{Subnet: subnet}}})
		mustWrite(t, filepath.Join(e.cfg.StateDir, "objects", "Network", name+"-uuid.json"), string(b))
	}
	forge("lanlike", "192.0.2.0/24") // the host's own segment
	forge("all", "0.0.0.0/0")
	forge("half", "0.0.0.0/1")
	forge("elsewhere", "198.51.100.0/24")
	n := l.Net()
	for _, d := range []string{"192.0.2.10/32", "192.0.2.1/32", "192.0.2.53/32", "192.0.2.77/32", "8.8.8.8/32", "1.1.1.1/32"} {
		if err := n.RouteAdd(ctx, ifconfig.Route{Dest: d, Interface: "jo0a"}); !api.IsCode(err, api.CodeForbidden) {
			t.Errorf("route %s into a jail: %v", d, err)
		}
	}
	for _, a := range []string{"192.0.2.1/32", "192.0.2.53/32", "192.0.2.77/32", "8.8.8.8/32"} {
		if err := n.AddrAdd(ctx, "jo0a", netip.MustParsePrefix(a)); !api.IsCode(err, api.CodeForbidden) {
			t.Errorf("address %s on a jail's link: %v", a, err)
		}
	}
	for _, d := range []string{"192.0.2.0/24", "0.0.0.0/0", "0.0.0.0/1"} {
		if err := n.RouteAdd(ctx, ifconfig.Route{Dest: d, Reject: true}); !api.IsCode(err, api.CodeForbidden) {
			t.Errorf("reject route %s: %v", d, err)
		}
	}
	// what a stored network names beyond the host's own traffic stays the daemon's word
	if err := n.RouteAdd(ctx, ifconfig.Route{Dest: "198.51.100.7/32", Interface: "jo0a"}); err != nil {
		t.Errorf("a route of an address of a stored network off the host's segments: %v", err)
	}
	// a network of the NDP proxy lies on the uplink's segment by design: its addresses are a jail's, the host's own are not
	e.net.AddIface(ifconfig.Iface{Name: "em1", Flags: []string{"UP"}, Inet6: []netip.Prefix{netip.MustParsePrefix("2001:db8:5::10/64")}})
	b, _ := json.Marshal(map[string]any{"kind": "Network", "metadata": api.ObjectMeta{Name: "v6", UUID: "v6-uuid"},
		"spec": api.NetworkSpec{Uplink: "em1", IPv6: &api.IPv6Net{Subnet: "2001:db8:5:0:100::/96", NDPProxy: true}}})
	mustWrite(t, filepath.Join(e.cfg.StateDir, "objects", "Network", "v6-uuid.json"), string(b))
	forge6 := func(name, subnet string) {
		b, _ := json.Marshal(map[string]any{"kind": "Network", "metadata": api.ObjectMeta{Name: name, UUID: name + "-uuid"},
			"spec": api.NetworkSpec{Uplink: "em1", IPv6: &api.IPv6Net{Subnet: subnet}}})
		mustWrite(t, filepath.Join(e.cfg.StateDir, "objects", "Network", name+"-uuid.json"), string(b))
	}
	forge6("routed6", "2001:db8:5:0:200::/96")
	// the host may hold an address of a network itself, on the loopback (its source towards the jails): the network's reject
	// route leaves it alone (its own route is more specific), a route of it into a jail does not
	forge6("lo6", "fd91:1::/64")
	e.net.AddIface(ifconfig.Iface{Name: "lo0", Groups: []string{"lo"}, Flags: []string{"UP"}, Inet6: []netip.Prefix{netip.MustParsePrefix("fd91:1::fff0/128")}})
	if err := n.RouteAdd(ctx, ifconfig.Route{Dest: "fd91:1::/64", Reject: true}); err != nil {
		t.Errorf("the reject route of a network the host holds an address of on the loopback: %v", err)
	}
	if err := n.RouteAdd(ctx, ifconfig.Route{Dest: "fd91:1::fff0/128", Interface: "jo0a"}); !api.IsCode(err, api.CodeForbidden) {
		t.Errorf("the host's own address into a jail: %v", err)
	}
	if err := n.RouteAdd(ctx, ifconfig.Route{Dest: "2001:db8:5:0:100::7/128", Interface: "jo0a"}); err != nil {
		t.Errorf("a jail of the NDP proxy network: %v", err)
	}
	for _, d := range []string{"2001:db8:5:0:200::7/128", "2001:db8:5::10/128"} {
		if err := n.RouteAdd(ctx, ifconfig.Route{Dest: d, Interface: "jo0a"}); !api.IsCode(err, api.CodeForbidden) {
			t.Errorf("route %s on the host's segment: %v", d, err)
		}
	}
}

// A network the daemon marks as one of the NDP proxy is exempt from the segment rule only on its own uplink, and only
// when the helper itself finds the prefix fit for the proxy (no address of the host inside, a plain uplink): a forged
// file that puts the flag on the host's own segment does not open it.
func TestForgedNDPProxyNetworksDoNotOpenTheHostsSegment(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.net.AddIface(ifconfig.Iface{Name: "em1", Flags: []string{"UP"}, Inet6: []netip.Prefix{netip.MustParsePrefix("2001:db8:5::10/64")}})
	e.net.AddIface(ifconfig.Iface{Name: "em2", Flags: []string{"UP"}, Inet6: []netip.Prefix{netip.MustParsePrefix("2001:db8:6::10/64")}})
	if _, _, err := e.net.EpairCreate(ctx, "jo0"); err != nil {
		t.Fatal(err)
	}
	store := func(name, uplink, subnet string) {
		b, _ := json.Marshal(map[string]any{"kind": "Network", "metadata": api.ObjectMeta{Name: name, UUID: name + "-uuid"},
			"spec": api.NetworkSpec{Uplink: uplink, IPv6: &api.IPv6Net{Subnet: subnet, NDPProxy: true}}})
		mustWrite(t, filepath.Join(e.cfg.StateDir, "objects", "Network", name+"-uuid.json"), string(b))
	}
	store("seg", "em1", "2001:db8:5::/64")         // the host's own segment, its address inside
	store("other", "em1", "2001:db8:6:0:100::/96") // on em2's segment, named with the uplink em1
	store("wide", "lo0", "2001:db8:5::/48")        // over em1's segment, named with the loopback as its uplink
	n := e.local.Net()
	for _, d := range []string{"2001:db8:5::77/128", "2001:db8:6:0:100::7/128"} {
		if err := n.RouteAdd(ctx, ifconfig.Route{Dest: d, Interface: "jo0a"}); !api.IsCode(err, api.CodeForbidden) {
			t.Errorf("route %s of a forged proxy network: %v", d, err)
		}
	}
	for _, d := range []string{"2001:db8:5::/64", "2001:db8:6:0:100::/96", "2001:db8:5::/48"} {
		if err := n.RouteAdd(ctx, ifconfig.Route{Dest: d, Reject: true}); !api.IsCode(err, api.CodeForbidden) {
			t.Errorf("reject route %s of a forged proxy network: %v", d, err)
		}
	}
}

// Overlapping stored networks: an address is refused when any network it lies in refuses it, whatever the order of the
// files.
func TestOverlappingStoredNetworksAreAllChecked(t *testing.T) {
	for _, names := range [][2]string{{"a", "b"}, {"b", "a"}} {
		e := newEnv(t)
		ctx := context.Background()
		e.net.AddIface(ifconfig.Iface{Name: "em1", Flags: []string{"UP"}, Inet6: []netip.Prefix{netip.MustParsePrefix("2001:db8:5::10/64")}})
		if _, _, err := e.net.EpairCreate(ctx, "jo0"); err != nil {
			t.Fatal(err)
		}
		write := func(name string, spec api.NetworkSpec) {
			b, _ := json.Marshal(map[string]any{"kind": "Network", "metadata": api.ObjectMeta{Name: name, UUID: name + "-uuid"}, "spec": spec})
			mustWrite(t, filepath.Join(e.cfg.StateDir, "objects", "Network", name+"-uuid.json"), string(b))
		}
		// one network the helper finds fit for the proxy on em1, one routed network over the same addresses
		write(names[0], api.NetworkSpec{Uplink: "em1", IPv6: &api.IPv6Net{Subnet: "2001:db8:5:0:100::/96", NDPProxy: true}})
		write(names[1], api.NetworkSpec{Uplink: "em1", IPv6: &api.IPv6Net{Subnet: "2001:db8:5:0:100::/96"}})
		if err := e.local.Net().RouteAdd(ctx, ifconfig.Route{Dest: "2001:db8:5:0:100::7/128", Interface: "jo0a"}); !api.IsCode(err, api.CodeForbidden) {
			t.Errorf("order %v: %v", names, err)
		}
	}
}

// A Local without a command runner (or without a network client) answers, it does not panic.
func TestHostHeldWithoutRunner(t *testing.T) {
	e := newEnv(t)
	e.storeLan(t, "10.0.0.0/24")
	l, err := NewLocal(e.cfg, Deps{Net: e.net}, WithoutChown())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, _, err := e.net.EpairCreate(ctx, "jo0"); err != nil {
		t.Fatal(err)
	}
	if err := l.Net().RouteAdd(ctx, ifconfig.Route{Dest: "10.0.0.7/32", Interface: "jo0a"}); err != nil {
		t.Errorf("without a runner: %v", err)
	}
	l2, _ := NewLocal(e.cfg, Deps{}, WithoutChown())
	if err := l2.checkStoredNetworkAddr(ctx, netip.MustParseAddr("10.0.0.7"), "x"); err != nil {
		t.Errorf("without a network client: %v", err)
	}
}
