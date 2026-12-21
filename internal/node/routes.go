package node

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
)

// ClientRoutes installs and removes the main-table /32 routes steering
// traffic to a native client into the tunnel device the client is bound
// to. Clients on the primary device are already covered by its connected
// client-subnet route; clients on dedicated per-protocol devices need an
// explicit host route, which also wins over the connected route
// deterministically.
type ClientRoutes struct{}

// EnsureRoute installs (idempotently) the /32 route to addr via device.
func (ClientRoutes) EnsureRoute(device string, addr netip.Prefix) error {
	link, err := netlink.LinkByName(device)
	if err != nil {
		return fmt.Errorf("link %s: %w", device, err)
	}
	if err := netlink.RouteReplace(clientRoute(link, addr)); err != nil {
		return fmt.Errorf("route %s via %s: %w", addr, device, err)
	}
	return nil
}

// RemoveRoute deletes the /32 route to addr via device. Deletion is
// best-effort: a missing route or device is not an error (the route dies
// with its device, and a future client reusing the address reinstalls the
// route via RouteReplace).
func (ClientRoutes) RemoveRoute(device string, addr netip.Prefix) error {
	link, err := netlink.LinkByName(device)
	if err != nil {
		return nil
	}
	_ = netlink.RouteDel(clientRoute(link, addr))
	return nil
}

// clientRoute builds the host route for a client address via a link.
func clientRoute(link netlink.Link, addr netip.Prefix) *netlink.Route {
	a := addr.Addr()
	return &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(a.BitLen(), a.BitLen())},
	}
}
