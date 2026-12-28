package priv

import (
	"context"
	"net/netip"
	"os"
	"slices"

	"jailops.net/jailops/internal/sys/ifconfig"
	"jailops.net/jailops/internal/sys/wgtool"
)

// heldAddr is an address the host's own traffic depends on, what it is, and whether the host holds it itself (an address
// of one of its interfaces) rather than reaching it (a gateway, a resolver).
type heldAddr struct {
	addr netip.Addr
	what string
	own  bool
}

// hostHeld are the addresses the host's own traffic depends on, read from the host itself and never from a file of the
// daemon: its addresses on the interfaces ifs (other is false for those to leave out), the gateways of its default
// routes and its resolvers.
func (l *Local) hostHeld(ctx context.Context, ifs []ifconfig.Iface, other func(ifconfig.Iface, netip.Prefix) bool) []heldAddr {
	var host []heldAddr
	for _, i := range ifs {
		for _, p := range append(append([]netip.Prefix{}, i.Inet...), i.Inet6...) {
			if other(i, p) {
				host = append(host, heldAddr{p.Addr().WithZone(""), "an address of " + i.Name, true})
			}
		}
	}
	for _, g := range (wgtool.Tool{R: l.d.Runner}).DefaultGateways(ctx) {
		host = append(host, heldAddr{g, "the default gateway", false})
	}
	if b, err := os.ReadFile(l.etcPath("resolv.conf")); err == nil {
		ns, _, _ := parseResolv(string(b))
		for _, n := range ns {
			if a, err := netip.ParseAddr(n); err == nil {
				host = append(host, heldAddr{a.WithZone(""), "a resolver", false})
			}
		}
	}
	return host
}

// checkHostHeld refuses an address or a route of a stored network (p) that the host's own traffic depends on: an address
// the host holds on an interface that is not JailOps's (as the address or host route p itself; a wider route, a reject
// route, leaves the host's own addresses alone, their routes are more specific), a route that covers the gateway of a
// default route or a resolver, anything that overlaps loopback, link-local or multicast, and, unless the network is one
// of the NDP proxy (onSegment: its prefix lies on the uplink's segment by design), anything on a segment of the host's
// interfaces but loopback (a backup node, a NAS, the router next to it). A stored network is a file the daemon writes;
// this bound is the helper's own, read from the host, so a forged network cannot take the host's traffic to itself, its
// neighbours, its gateway or its resolvers into a jail. What a stored network names beyond that (which other addresses
// are a jail's) stays the daemon's word.
func (l *Local) checkHostHeld(ctx context.Context, p netip.Prefix, onSegment bool, what string) error {
	for _, s := range wgSpecial {
		if p.Overlaps(s) {
			return forbidden("%s: %s overlaps %s (loopback, link-local or multicast)", what, p, s)
		}
	}
	var ifs []ifconfig.Iface
	if l.d.Net != nil {
		var err error
		if ifs, err = l.d.Net.List(ctx); err != nil {
			return err
		}
	}
	single := p.Bits() == p.Addr().BitLen()
	for _, h := range l.hostHeld(ctx, ifs, func(i ifconfig.Iface, _ netip.Prefix) bool { return !ifconfig.HasMarker(i.Description) }) {
		if h.own && single && p.Addr() == h.addr || !h.own && p.Contains(h.addr) {
			return forbidden("%s: %s covers %s, %s of the host", what, p, h.addr, h.what)
		}
	}
	if onSegment {
		return nil
	}
	for _, i := range ifs {
		if ifconfig.HasMarker(i.Description) || slices.Contains(i.Groups, "lo") {
			continue
		}
		for _, c := range append(append([]netip.Prefix{}, i.Inet...), i.Inet6...) {
			if !c.Addr().IsLinkLocalUnicast() && c.Masked().Overlaps(p) {
				return forbidden("%s: %s lies on %s, a segment of %s of the host", what, p, c.Masked(), i.Name)
			}
		}
	}
	return nil
}
