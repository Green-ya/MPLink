package main

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"

	"mplink/internal/clients"
	"mplink/internal/mesh"
	"mplink/internal/node"
	"mplink/internal/tunnel"
)

// nodeRole derives the display role from the flags: a node serving LAN
// prefixes is a gateway, one advertising a default route is an internet
// exit; both combine.
func nodeRole(advertisePrefix string, exitNode bool) string {
	switch {
	case advertisePrefix != "" && exitNode:
		return "gateway+exit"
	case exitNode:
		return "exit"
	case advertisePrefix != "":
		return "gateway"
	default:
		return "node"
	}
}

// parseOrigins builds the originated prefix list from the flags.
func parseOrigins(advertisePrefix string, exitNode bool) ([]netip.Prefix, error) {
	var origins []netip.Prefix
	for _, s := range strings.Split(advertisePrefix, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", s, err)
		}
		origins = append(origins, p)
	}
	if exitNode {
		origins = append(origins, netip.MustParsePrefix("0.0.0.0/0"))
	}
	return origins, nil
}

// clientAllowed builds the AllowedIPs list offered to native clients: the
// mesh tunnel range plus the prefixes this node serves (LAN subnets, and
// 0.0.0.0/0 when the node is an internet exit).
func clientAllowed(tunnelAddr, advertisePrefix string, exitNode bool) ([]netip.Prefix, error) {
	_, tunnelNet, err := net.ParseCIDR(tunnelAddr)
	if err != nil {
		return nil, fmt.Errorf("parse -tunnel-addr: %w", err)
	}
	addr, ok := netip.AddrFromSlice(tunnelNet.IP)
	if !ok {
		return nil, fmt.Errorf("parse -tunnel-addr: bad network %q", tunnelNet.IP)
	}
	out := []netip.Prefix{netip.PrefixFrom(addr.Unmap(), onesOf(tunnelNet))}
	origins, err := parseOrigins(advertisePrefix, exitNode)
	if err != nil {
		return nil, err
	}
	return append(out, origins...), nil
}

// onesOf counts the leading one bits of an IPv4 mask.
func onesOf(n *net.IPNet) int {
	ones, _ := n.Mask.Size()
	return ones
}

// peerSourceFunc adapts a closure to mesh.PeerSource.
type peerSourceFunc func() ([]mesh.Neighbor, error)

// Neighbors implements mesh.PeerSource.
func (f peerSourceFunc) Neighbors() ([]mesh.Neighbor, error) { return f() }

// meshNeighbors lists the tunnel peers across all devices as mesh
// neighbors: peer device key, its tunnel IP taken from its AllowedIP, and
// the link protocol. The stable node ID behind each device key is learned
// by the engine via link pings. Client devices carry no mesh links, and
// client peers on the primary device (registered in mgr) never speak the
// mesh protocol — both are excluded so the neighbor list and topology
// show real links only.
func meshNeighbors(links *node.Manager, mgr *clients.Manager) ([]mesh.Neighbor, error) {
	var out []mesh.Neighbor
	for _, dev := range links.Devices() {
		if dev.ClientDevice() {
			continue
		}
		status, err := dev.Driver.DeviceStatus(dev.Name)
		if err != nil {
			return nil, err
		}
		var local netip.Addr
		if p, err := netip.ParsePrefix(dev.Address); err == nil {
			local = p.Addr()
		}
		for _, p := range status.Peers {
			if mgr != nil && mgr.HasPublicKey(p.PublicKey) {
				continue
			}
			addr, ok := netip.AddrFromSlice(p.AllowedIP.IP)
			if !ok {
				continue
			}
			out = append(out, mesh.Neighbor{
				ID: p.PublicKey, Addr: addr.Unmap(),
				LocalAddr: local, Iface: dev.Name, Proto: dev.Proto,
			})
		}
	}
	return out, nil
}

// restoreClients re-applies persisted native clients after a restart:
// tunnel devices are recreated empty, so every client peer must be
// configured on its device again, and clients bound to non-primary
// devices need their host route reinstalled.
func restoreClients(links *node.Manager, mgr *clients.Manager) {
	router := node.ClientRoutes{}
	for _, c := range mgr.List() {
		dev, ok := links.Primary()
		if c.Device != "" {
			dev, ok = links.Get(c.Device)
		}
		if !ok {
			log.Printf("client %s: device %q not found, skipping", c.Name, c.Device)
			continue
		}
		peer := tunnel.Peer{PublicKey: c.PublicKey, AllowedIP: c.AllowedIPNet()}
		if err := dev.Driver.ConfigurePeer(dev.Name, peer); err != nil {
			log.Printf("client %s: configure peer: %v", c.Name, err)
			continue
		}
		if c.Device != "" {
			if err := router.EnsureRoute(dev.Name, c.Prefix()); err != nil {
				log.Printf("client %s: route: %v", c.Name, err)
			}
		}
	}
}
