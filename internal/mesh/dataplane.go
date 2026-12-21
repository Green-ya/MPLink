package mesh

import (
	"errors"
	"fmt"
	"hash/crc32"
	"net"
	"net/netip"
	"sync"

	"github.com/vishvananda/netlink"
)

// meshRoutePriority keeps mesh routes below the underlay defaults so a
// learned default route (internet-exit role) can never break tunnel
// connectivity itself.
const meshRoutePriority = 100

// ipipMTU is the IPIP tunnel MTU: the WireGuard device MTU (1420) minus the
// outer IP header.
const ipipMTU = 1400

// routeOps abstracts the netlink calls for tests.
type routeOps interface {
	linkIndex(name string) (int, error)
	tunnelEnsure(name string, local, remote netip.Addr, mtu int) (int, error)
	tunnelDel(name string) error
	routeReplace(r *netlink.Route) error
	routeDel(r *netlink.Route) error
}

type netlinkRouteOps struct{}

func (netlinkRouteOps) linkIndex(name string) (int, error) {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return 0, err
	}
	return link.Attrs().Index, nil
}

func (netlinkRouteOps) tunnelEnsure(name string, local, remote netip.Addr, mtu int) (int, error) {
	if link, err := netlink.LinkByName(name); err == nil {
		return link.Attrs().Index, nil
	}
	link := &netlink.Iptun{
		LinkAttrs: netlink.LinkAttrs{Name: name, MTU: mtu},
		Local:     local.AsSlice(),
		Remote:    remote.AsSlice(),
	}
	if err := netlink.LinkAdd(link); err != nil {
		return 0, err
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return 0, err
	}
	// Local /32 address only, deliberately WITHOUT a peer address: a
	// point-to-point peer would auto-install a connected host route for
	// the neighbor's tunnel IP via this IPIP device, and the tunnel's own
	// outer packets would then recurse into itself. Source selection for
	// transit packets uses this address; delivery is by the tunnel's
	// outer header, the peer needs no interface address.
	addr := &netlink.Addr{
		IPNet: &net.IPNet{IP: local.AsSlice(), Mask: net.CIDRMask(local.BitLen(), local.BitLen())},
	}
	if err := netlink.AddrAdd(link, addr); err != nil {
		return 0, err
	}
	return link.Attrs().Index, nil
}

func (netlinkRouteOps) tunnelDel(name string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return nil // already gone
	}
	return netlink.LinkDel(link)
}

func (netlinkRouteOps) routeReplace(r *netlink.Route) error { return netlink.RouteReplace(r) }

func (netlinkRouteOps) routeDel(r *netlink.Route) error { return netlink.RouteDel(r) }

// tunInfo tracks one per-neighbor IPIP tunnel.
type tunInfo struct {
	name string
	idx  int
}

// NetlinkDataplane reconciles the kernel FIB with the routes the engine
// selects. Transit traffic travels inside per-neighbor IPIP tunnels layered
// on the WireGuard link: outer packets always go between direct neighbors
// (whose /32 sits in their AllowedIPs), so the WireGuard cryptokey source
// checks hold even on asymmetric multi-hop paths.
type NetlinkDataplane struct {
	LinkName string
	SelfAddr netip.Addr

	mu      sync.Mutex
	ops     routeOps
	routes  map[netip.Prefix]Neighbor
	tunnels map[string]tunInfo     // neighbor ID -> tunnel
	direct  map[string]directRoute // neighbor ID -> link-local /32 in the main table
}

// directRoute tracks a main-table /32 to a neighbor's link address and the
// link index it points at (recreating a link device changes its ifindex).
type directRoute struct {
	addr netip.Addr
	idx  int
}

// NewNetlinkDataplane returns a dataplane programming IPIP tunnels over the
// given WireGuard link. selfAddr is the node's own tunnel IP.
func NewNetlinkDataplane(linkName string, selfAddr netip.Addr) *NetlinkDataplane {
	return &NetlinkDataplane{
		LinkName: linkName,
		SelfAddr: selfAddr,
		ops:      netlinkRouteOps{},
		routes:   make(map[netip.Prefix]Neighbor),
		tunnels:  make(map[string]tunInfo),
		direct:   make(map[string]directRoute),
	}
}

// Sync implements Dataplane.
func (d *NetlinkDataplane) Sync(routes map[netip.Prefix]Neighbor, all []Neighbor) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	var errs []error

	// Maintain one tunnel per live neighbor (both directions; decapsulation
	// needs the matching local/remote pair), drop tunnels of gone ones. The
	// tunnel's local address is the link device's address: the outer
	// packets must pass the peer's cryptokey check on that link.
	want := make(map[string]Neighbor, len(all))
	for _, n := range all {
		want[n.ID] = n
	}
	for id, n := range want {
		if _, ok := d.tunnels[id]; ok {
			continue
		}
		local := n.LocalAddr
		if !local.IsValid() {
			local = d.SelfAddr
		}
		name := tunnelName(id)
		idx, err := d.ops.tunnelEnsure(name, local, n.Addr, ipipMTU)
		if err != nil {
			errs = append(errs, fmt.Errorf("tunnel %s to %s: %w", name, n.Addr, err))
			continue
		}
		d.tunnels[id] = tunInfo{name: name, idx: idx}
	}

	// Direct /32 routes to every live neighbor's link address via its link
	// device, in the main table: link addresses live in the dedicated link
	// pool and are never advertised into the mesh, so these routes only
	// ever carry link-local traffic (engine pings, IPIP outer headers) and
	// can never recurse into the tunnels.
	for id, n := range want {
		iface := n.Iface
		if iface == "" {
			iface = d.LinkName
		}
		idx, err := d.ops.linkIndex(iface)
		if err != nil {
			errs = append(errs, fmt.Errorf("link %s: %w", iface, err))
			continue
		}
		if cur, ok := d.direct[id]; ok && cur.addr == n.Addr && cur.idx == idx {
			continue
		}
		r := &netlink.Route{
			LinkIndex: idx,
			Dst:       &net.IPNet{IP: n.Addr.AsSlice(), Mask: net.CIDRMask(n.Addr.BitLen(), n.Addr.BitLen())},
		}
		if err := d.ops.routeReplace(r); err != nil {
			errs = append(errs, fmt.Errorf("direct route %s: %w", n.Addr, err))
			continue
		}
		d.direct[id] = directRoute{addr: n.Addr, idx: idx}
	}
	for id, dr := range d.direct {
		if _, ok := want[id]; ok {
			continue
		}
		// Scope deletion to the link index: a replacement link device to
		// the same peer /32 must keep its route when the old link is removed.
		r := &netlink.Route{
			LinkIndex: dr.idx,
			Dst:       &net.IPNet{IP: dr.addr.AsSlice(), Mask: net.CIDRMask(dr.addr.BitLen(), dr.addr.BitLen())},
		}
		if err := d.ops.routeDel(r); err != nil {
			errs = append(errs, fmt.Errorf("del direct route %s: %w", dr.addr, err))
		}
		delete(d.direct, id)
	}

	// Kernel FIB diff over the tunnels. Done before tearing down unused
	// tunnels: routes of a departed neighbor still need its link index to
	// be deleted cleanly.
	for p, old := range d.routes {
		if cur, ok := routes[p]; !ok || cur != old {
			tun, tok := d.tunnels[old.ID]
			if !tok {
				continue
			}
			ipnet := ipnetOf(p)
			r := &netlink.Route{LinkIndex: tun.idx, Dst: &ipnet, Priority: meshRoutePriority}
			if err := d.ops.routeDel(r); err != nil {
				errs = append(errs, fmt.Errorf("del %s: %w", p, err))
			}
		}
	}
	for p, nh := range routes {
		if cur, ok := d.routes[p]; ok && cur == nh {
			continue
		}
		tun, ok := d.tunnels[nh.ID]
		if !ok {
			errs = append(errs, fmt.Errorf("no tunnel to %s for %s", nh.ID, p))
			continue
		}
		ipnet := ipnetOf(p)
		r := &netlink.Route{
			LinkIndex: tun.idx,
			Dst:       &ipnet,
			Priority:  meshRoutePriority,
			// Traffic into the mesh is sourced from the node identity
			// address, not a link-local one: replies must be routable
			// back through the mesh, not via the point-to-point link.
			Src: d.SelfAddr.AsSlice(),
		}
		if err := d.ops.routeReplace(r); err != nil {
			errs = append(errs, fmt.Errorf("add %s via %s: %w", p, tun.name, err))
		}
	}

	// Tear down tunnels of neighbors that left the mesh; their routes are
	// already withdrawn above.
	for id, tun := range d.tunnels {
		if _, ok := want[id]; !ok {
			if err := d.ops.tunnelDel(tun.name); err != nil {
				errs = append(errs, fmt.Errorf("del tunnel %s: %w", tun.name, err))
			}
			delete(d.tunnels, id)
		}
	}

	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	d.routes = make(map[netip.Prefix]Neighbor, len(routes))
	for p, nh := range routes {
		d.routes[p] = nh
	}
	return nil
}

// tunnelName derives a <=15-char interface name from the neighbor ID.
func tunnelName(neighborID string) string {
	return fmt.Sprintf("mpl-%08x", crc32.ChecksumIEEE([]byte(neighborID)))
}

// ipnetOf converts a netip prefix to net.IPNet.
func ipnetOf(p netip.Prefix) net.IPNet {
	return net.IPNet{
		IP:   p.Addr().AsSlice(),
		Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen()),
	}
}
