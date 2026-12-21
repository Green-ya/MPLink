package mesh

import (
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
)

type fakeRouteOps struct {
	nextIdx  int
	linkIdx  int
	tunnels  map[string]int // tunnel name -> link index
	ensured  []string       // tunnels created, in order
	tunDel   []string       // tunnels deleted, in order
	replaced []*netlink.Route
	deleted  []*netlink.Route
}

func newFakeRouteOps() *fakeRouteOps {
	return &fakeRouteOps{nextIdx: 100, linkIdx: 7, tunnels: make(map[string]int)}
}

func (f *fakeRouteOps) linkIndex(name string) (int, error) { return f.linkIdx, nil }

func (f *fakeRouteOps) tunnelEnsure(name string, local, remote netip.Addr, mtu int) (int, error) {
	if idx, ok := f.tunnels[name]; ok {
		return idx, nil
	}
	f.nextIdx++
	f.tunnels[name] = f.nextIdx
	f.ensured = append(f.ensured, name)
	return f.nextIdx, nil
}

func (f *fakeRouteOps) tunnelDel(name string) error {
	f.tunDel = append(f.tunDel, name)
	delete(f.tunnels, name)
	return nil
}

func (f *fakeRouteOps) routeReplace(r *netlink.Route) error {
	f.replaced = append(f.replaced, r)
	return nil
}

func (f *fakeRouteOps) routeDel(r *netlink.Route) error {
	f.deleted = append(f.deleted, r)
	return nil
}

func newTestDataplane() (*NetlinkDataplane, *fakeRouteOps) {
	ops := newFakeRouteOps()
	d := NewNetlinkDataplane("wg0", netip.MustParseAddr("10.0.0.9"))
	d.ops = ops
	return d, ops
}

func TestDataplaneSyncInstallsAndShrinks(t *testing.T) {
	d, ops := newTestDataplane()
	routes := map[netip.Prefix]Neighbor{
		pfx("10.2.0.0/24"): neighbor1,
		pfx("10.3.0.0/24"): neighbor2,
	}
	all := []Neighbor{neighbor1, neighbor2}

	if err := d.Sync(routes, all); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	// One IPIP tunnel per neighbor, one kernel route per prefix riding the
	// tunnel of its next hop.
	if len(ops.ensured) != 2 {
		t.Fatalf("ensured = %v, want 2 tunnels", ops.ensured)
	}
	// 2 mesh routes via tunnels + 2 direct link routes.
	if len(ops.replaced) != 4 {
		t.Fatalf("replaced = %v, want 2 mesh + 2 direct routes", ops.replaced)
	}
	for _, r := range ops.replaced {
		if r.Priority != meshRoutePriority {
			continue // direct link route
		}
		var nh Neighbor
		switch r.Dst.String() {
		case "10.2.0.0/24":
			nh = neighbor1
		case "10.3.0.0/24":
			nh = neighbor2
		default:
			t.Fatalf("unexpected mesh route dst %s", r.Dst)
		}
		if want := ops.tunnels[tunnelName(nh.ID)]; r.LinkIndex != want {
			t.Fatalf("route %s via link %d, want tunnel %s (index %d)", r.Dst, r.LinkIndex, tunnelName(nh.ID), want)
		}
	}

	// Idempotent re-sync: no new netlink calls.
	if err := d.Sync(routes, all); err != nil {
		t.Fatal(err)
	}
	if len(ops.ensured) != 2 || len(ops.replaced) != 4 || len(ops.deleted) != 0 {
		t.Fatalf("re-sync was not a no-op: ensured=%d replaced=%d deleted=%d",
			len(ops.ensured), len(ops.replaced), len(ops.deleted))
	}

	// Failover: 10.2.0.0/24 moves from neighbor1's tunnel to neighbor2's.
	routes[pfx("10.2.0.0/24")] = neighbor2
	if err := d.Sync(routes, all); err != nil {
		t.Fatal(err)
	}
	if len(ops.deleted) != 1 || ops.deleted[0].Dst.String() != "10.2.0.0/24" {
		t.Fatalf("deleted = %v, want the moved route", ops.deleted)
	}
	if len(ops.replaced) != 5 {
		t.Fatalf("replaced = %v, want the re-installed route", ops.replaced)
	}
	moved := ops.replaced[4]
	if want := ops.tunnels[tunnelName(neighbor2.ID)]; moved.LinkIndex != want {
		t.Fatalf("moved route via link %d, want neighbor2 tunnel (index %d)", moved.LinkIndex, want)
	}

	// neighbor1 leaves the mesh: its tunnel and routes are cleaned up.
	routes[pfx("10.3.0.0/24")] = neighbor2
	if err := d.Sync(routes, []Neighbor{neighbor2}); err != nil {
		t.Fatal(err)
	}
	if len(ops.tunDel) != 1 || ops.tunDel[0] != tunnelName(neighbor1.ID) {
		t.Fatalf("tunnel deletions = %v, want %s", ops.tunDel, tunnelName(neighbor1.ID))
	}

	// Full withdrawal: no routes, no neighbors, kernel cleaned up.
	if err := d.Sync(nil, nil); err != nil {
		t.Fatal(err)
	}
	// 2 mesh routes + 2 direct link routes + the moved one.
	if len(ops.deleted) != 5 {
		t.Fatalf("deleted = %v, want all routes removed", ops.deleted)
	}
	if len(ops.tunDel) != 2 {
		t.Fatalf("tunnel deletions = %v, want all tunnels removed", ops.tunDel)
	}
	if len(d.routes) != 0 || len(d.tunnels) != 0 {
		t.Fatalf("state after withdrawal: routes=%v tunnels=%v, want empty", d.routes, d.tunnels)
	}
}

func TestDataplaneInstallsDirectNeighborRouteViaTunnel(t *testing.T) {
	// A route to a direct neighbor's identity address rides the IPIP
	// tunnel like any other route: the tunnel's outer packets are sourced
	// from the link address, which has its own main-table /32 via the link
	// device, so there is no recursion and WireGuard cryptokey routing
	// only ever sees the link address.
	d, ops := newTestDataplane()
	routes := map[netip.Prefix]Neighbor{
		pfx("10.0.0.1/32"): neighbor1, // neighbor1's own tunnel address
	}
	all := []Neighbor{neighbor1}

	if err := d.Sync(routes, all); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	// Two routes: the mesh route via the IPIP tunnel and the direct /32 to
	// the neighbor's link address via the link device.
	if len(ops.replaced) != 2 {
		t.Fatalf("replaced = %v, want mesh route + direct link route", ops.replaced)
	}
	var meshR, directR *netlink.Route
	for _, r := range ops.replaced {
		if r.Dst.String() == "10.0.0.1/32" && r.Priority == meshRoutePriority {
			meshR = r
		} else if r.Dst.String() == "10.0.0.1/32" {
			directR = r
		}
	}
	if meshR == nil || directR == nil {
		t.Fatalf("replaced = %v, want one tunnel route and one direct route", ops.replaced)
	}
	if directR.LinkIndex != 7 {
		t.Fatalf("direct route link = %d, want link device index 7", directR.LinkIndex)
	}
}

func TestDataplaneDropsDirectRouteWithNeighbor(t *testing.T) {
	d, ops := newTestDataplane()
	all := []Neighbor{neighbor1, neighbor2}
	routes := map[netip.Prefix]Neighbor{
		pfx("10.2.0.0/24"): neighbor1,
		pfx("10.3.0.0/24"): neighbor2,
	}
	if err := d.Sync(routes, all); err != nil {
		t.Fatal(err)
	}

	// neighbor1 leaves: its direct link route is removed too.
	routes = map[netip.Prefix]Neighbor{
		pfx("10.3.0.0/24"): neighbor2,
	}
	if err := d.Sync(routes, []Neighbor{neighbor2}); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range ops.deleted {
		if r.Dst.String() == "10.0.0.1/32" {
			found = true
		}
	}
	if !found {
		t.Fatalf("deleted = %v, want neighbor1 link /32 removed", ops.deleted)
	}
}

func TestDataplaneReinstallsDirectRouteAfterLinkRecreate(t *testing.T) {
	d, ops := newTestDataplane()
	if err := d.Sync(nil, []Neighbor{neighbor1}); err != nil {
		t.Fatal(err)
	}
	if len(ops.replaced) != 1 {
		t.Fatalf("initial direct routes = %d, want 1", len(ops.replaced))
	}
	// Link device recreated (e.g. wg -> awg): same address, new ifindex.
	ops.linkIdx = 42
	if err := d.Sync(nil, []Neighbor{neighbor1}); err != nil {
		t.Fatal(err)
	}
	if len(ops.replaced) != 2 || ops.replaced[1].LinkIndex != 42 {
		t.Fatalf("after recreate replaced = %+v, want direct route on ifindex 42", ops.replaced)
	}
}

func TestDataplaneKeepsReplacementLinkRouteOnOldLinkDelete(t *testing.T) {
	d, ops := newTestDataplane()
	n1 := neighbor1
	n2 := n1 // same peer /32 learned on a replacement link device
	n2.ID = "peer-key-new"
	if err := d.Sync(nil, []Neighbor{n1}); err != nil {
		t.Fatal(err)
	}
	if err := d.Sync(nil, []Neighbor{n1, n2}); err != nil {
		t.Fatal(err)
	}
	if err := d.Sync(nil, []Neighbor{n2}); err != nil {
		t.Fatal(err)
	}
	if len(ops.deleted) != 1 || ops.deleted[0].LinkIndex != 7 {
		t.Fatalf("deleted = %+v, want old link index only", ops.deleted)
	}
	if got := d.direct[n2.ID]; got.idx != 7 {
		t.Fatalf("replacement direct route lost: %+v", got)
	}
}

func TestDataplaneCompilesAgainstInterface(t *testing.T) {
	var _ Dataplane = (*NetlinkDataplane)(nil)
	var _ Dataplane = (*fakeDP)(nil)
}
