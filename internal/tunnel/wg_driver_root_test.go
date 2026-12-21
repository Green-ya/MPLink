//go:build linux

package tunnel

import (
	"net"
	"os"
	"testing"

	"github.com/advanced-wg/awgctrl-go/wgtypes"
	"github.com/vishvananda/netlink"
)

// TestWGDriverRoot is the Sprint 1 acceptance check on a real kernel device.
// It requires root (CAP_NET_ADMIN) and the wireguard kernel module.
func TestWGDriverRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root and the wireguard kernel module")
	}
	if !hasCapNetAdmin() {
		t.Skip("requires CAP_NET_ADMIN (e.g. plain container root is not enough)")
	}
	d, err := NewWGDriver(51820)
	if err != nil {
		t.Fatalf("NewWGDriver: %v", err)
	}
	defer d.Close("wgmipltest")

	const name = "wgmipltest" // interface names are limited to 15 chars
	link := &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: name}}
	t.Cleanup(func() { netlink.LinkDel(link) })

	if err := d.CreateDevice(name); err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}

	ip, ipnet, err := net.ParseCIDR("10.99.0.1/24")
	if err != nil {
		t.Fatal(err)
	}
	// ParseCIDR masks the address; keep the full host address.
	prefix := net.IPNet{IP: ip, Mask: ipnet.Mask}
	if err := d.AssignAddress(name, prefix); err != nil {
		t.Fatalf("AssignAddress: %v", err)
	}
	devLink, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatalf("LinkByName: %v", err)
	}
	addrs, err := netlink.AddrList(devLink, netlink.FAMILY_ALL)
	if err != nil {
		t.Fatalf("AddrList: %v", err)
	}
	foundAddr := false
	for _, a := range addrs {
		if a.IPNet != nil && a.IPNet.String() == "10.99.0.1/24" {
			foundAddr = true
		}
	}
	if !foundAddr {
		t.Fatalf("address 10.99.0.1/24 not found on %s: %v", name, addrs)
	}

	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, peerNet, err := net.ParseCIDR("10.99.0.2/32")
	if err != nil {
		t.Fatal(err)
	}
	peer := Peer{PublicKey: priv.PublicKey().String(), AllowedIP: *peerNet}
	if err := d.ConfigurePeer(name, peer); err != nil {
		t.Fatalf("ConfigurePeer: %v", err)
	}

	st, err := d.DeviceStatus(name)
	if err != nil {
		t.Fatalf("DeviceStatus: %v", err)
	}
	if !st.Up {
		t.Fatal("device reported down")
	}
	found := false
	for _, p := range st.Peers {
		if p.PublicKey == peer.PublicKey {
			found = true
		}
	}
	if !found {
		t.Fatalf("peer %s not visible via DeviceStatus", peer.PublicKey)
	}
}
