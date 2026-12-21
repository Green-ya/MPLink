//go:build linux

package tunnel

import (
	"net"
	"os"
	"testing"

	"github.com/advanced-wg/awgctrl-go/wgtypes"
	"github.com/vishvananda/netlink"
)

// amneziaModuleAvailable probes the kernel by creating and deleting a throwaway
// amneziawg link.
func amneziaModuleAvailable() bool {
	probe := &netlink.GenericLink{
		LinkAttrs: netlink.LinkAttrs{Name: "awgmiplprb"},
		LinkType:  awgLinkType,
	}
	if err := netlink.LinkAdd(probe); err != nil {
		return false
	}
	netlink.LinkDel(probe)
	return true
}

// TestAWGDriverRoot is the AmneziaWG acceptance check on a real kernel
// device. It requires root (CAP_NET_ADMIN) and the amneziawg kernel module
// (or userspace equivalent); it skips when the module is not available.
func TestAWGDriverRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root and the amneziawg kernel module")
	}
	if !hasCapNetAdmin() {
		t.Skip("requires CAP_NET_ADMIN (e.g. plain container root is not enough)")
	}
	if !amneziaModuleAvailable() {
		t.Skip("amneziawg kernel module not available")
	}
	params := AWGParams{
		Jc: 3, Jmin: 40, Jmax: 70, S1: 15, S2: 20,
		H1: "1", H2: "2", H3: "3", H4: "4",
	}
	d, err := NewAWGDriver(51821, params)
	if err != nil {
		t.Fatalf("NewAWGDriver: %v", err)
	}
	defer d.Close("awgmipltest")

	const name = "awgmipltest" // interface names are limited to 15 chars
	link := &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Name: name}, LinkType: awgLinkType}
	t.Cleanup(func() { netlink.LinkDel(link) })

	if err := d.CreateDevice(name); err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}

	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, peerNet, err := net.ParseCIDR("10.98.0.2/32")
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
