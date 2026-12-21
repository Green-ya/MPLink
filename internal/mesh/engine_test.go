package mesh

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

// fakePeers returns a fixed neighbor set.
type fakePeers struct {
	neighbors []Neighbor
}

func (f *fakePeers) Neighbors() ([]Neighbor, error) { return f.neighbors, nil }

// fakeLink scripts one neighbor's ping behavior.
type fakeLink struct {
	rtt    time.Duration
	devID  string // device ID the ping presents; empty: derive from address
	nodeID string // node ID the ping presents; empty: same as devID
	down   bool
}

// fakeTransport serves scripted ping results and records advertisements.
type fakeTransport struct {
	links map[string]*fakeLink // neighbor address -> link
	sent  map[string][]Update  // neighbor address -> updates
}

func newFakeTransport() *fakeTransport {
	return &fakeTransport{links: make(map[string]*fakeLink), sent: make(map[string][]Update)}
}

func (f *fakeTransport) add(addr string, rtt time.Duration) {
	f.links[addr] = &fakeLink{rtt: rtt}
}

// addNode registers a link presenting an explicit device and node ID
// (multi-link tests: several devices may lead to the same node).
func (f *fakeTransport) addNode(addr, devID, nodeID string, rtt time.Duration) {
	f.links[addr] = &fakeLink{rtt: rtt, devID: devID, nodeID: nodeID}
}

func (f *fakeTransport) Ping(ctx context.Context, addr netip.Addr) (time.Duration, PeerInfo, error) {
	l, ok := f.links[addr.String()]
	if !ok || l.down {
		return 0, PeerInfo{}, errors.New("fake: unreachable")
	}
	// In tests the node ID is the last address byte ("10.0.0.2" -> "node2"),
	// unless the link was registered with explicit device/node IDs.
	devID, nodeID := l.devID, l.nodeID
	if devID == "" {
		devID = "node" + string(addr.String()[len(addr.String())-1])
	}
	if nodeID == "" {
		nodeID = devID
	}
	return l.rtt, PeerInfo{ID: devID, NodeID: nodeID, Name: nodeID, Role: "node"}, nil
}

func (f *fakeTransport) Advertise(ctx context.Context, addr netip.Addr, u Update) error {
	f.sent[addr.String()] = append(f.sent[addr.String()], u)
	return nil
}

// fakeDP records Sync calls.
type fakeDP struct {
	routes    map[netip.Prefix]Neighbor
	neighbors []Neighbor
	calls     int
}

func (f *fakeDP) Sync(routes map[netip.Prefix]Neighbor, all []Neighbor) error {
	f.routes = routes
	f.neighbors = all
	f.calls++
	return nil
}

func mustAddr(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return a
}

var (
	neighbor1 = Neighbor{ID: "node1", Addr: mustAddr("10.0.0.1")}
	neighbor2 = Neighbor{ID: "node2", Addr: mustAddr("10.0.0.2")}
)

func newTwoNeighborEngine(t *testing.T, originate []netip.Prefix) (*Engine, *fakeTransport, *fakeDP) {
	t.Helper()
	peers := &fakePeers{neighbors: []Neighbor{neighbor1, neighbor2}}
	tr := newFakeTransport()
	tr.add(neighbor1.Addr.String(), time.Millisecond)
	tr.add(neighbor2.Addr.String(), 5*time.Millisecond)
	dp := &fakeDP{}
	e := NewEngine(Config{
		SelfID: "self", Interval: time.Second, Timeout: 100 * time.Millisecond,
		Originate: originate,
	}, peers, tr, dp)
	return e, tr, dp
}

// TestEngineReceiveUnknownNeighbor rejects updates from non-peers.
func TestEngineReceiveUnknownNeighbor(t *testing.T) {
	e, _, _ := newTwoNeighborEngine(t, nil)
	err := e.Receive(Update{SenderID: "stranger", Routes: []Advertisement{
		adv("10.1.0.0/24", "b", 1, 0),
	}})
	var unk *UnknownNeighborError
	if !errors.As(err, &unk) {
		t.Fatalf("err = %v, want UnknownNeighborError", err)
	}
}

// TestEngineTickAndFailover drives a full scenario:
// two relays advertise B's prefix, then the better link dies and the
// selection must move to the other relay.
func TestEngineTickAndFailover(t *testing.T) {
	e, tr, dp := newTwoNeighborEngine(t, nil)

	e.tick(context.Background())

	// Both links up and measured.
	st := e.Neighbors()
	if len(st) != 2 {
		t.Fatalf("neighbors = %+v", st)
	}
	for _, s := range st {
		if !s.Up {
			t.Fatalf("neighbor %s down after successful ping", s.ID)
		}
		if s.RTTus <= 0 {
			t.Fatalf("neighbor %s RTT not recorded", s.ID)
		}
	}

	// Advertisement went to both neighbors.
	if len(tr.sent[neighbor1.Addr.String()]) != 1 || len(tr.sent[neighbor2.Addr.String()]) != 1 {
		t.Fatalf("advertisements = %+v", tr.sent)
	}

	// B's prefix arrives via both relays; node1 has the cheaper link.
	a := adv("10.2.0.0/24", "b", 1, 10000)
	if err := e.Receive(Update{SenderID: "node1", Routes: []Advertisement{a}}); err != nil {
		t.Fatal(err)
	}
	if err := e.Receive(Update{SenderID: "node2", Routes: []Advertisement{a}}); err != nil {
		t.Fatal(err)
	}
	routes := e.Routes()
	if len(routes) != 1 || routes[0].NextHop != "node1" {
		t.Fatalf("routes = %+v, want via node1", routes)
	}
	if dp.routes[pfx("10.2.0.0/24")].ID != "node1" {
		t.Fatalf("dataplane = %+v, want via node1", dp.routes)
	}

	// Split horizon: node1 must NOT receive the route back.
	for _, u := range tr.sent[neighbor1.Addr.String()] {
		for _, sent := range u.Routes {
			if sent.Prefix == pfx("10.2.0.0/24") && sent.Metric != InfiniteMetric {
				t.Fatal("route advertised back to its next hop (split horizon violated)")
			}
		}
	}

	// Link node1 dies: selection must move to node2.
	tr.links[neighbor1.Addr.String()].down = true
	e.tick(context.Background())
	routes = e.Routes()
	if len(routes) != 1 || routes[0].NextHop != "node2" {
		t.Fatalf("after failover routes = %+v, want via node2", routes)
	}
	if dp.routes[pfx("10.2.0.0/24")].ID != "node2" {
		t.Fatalf("after failover dataplane = %+v, want via node2", dp.routes)
	}
	for _, s := range e.Neighbors() {
		if s.ID == "node1" && s.Up {
			t.Fatal("node1 still up after ping failure")
		}
	}
}

// TestEngineOriginatesOwnPrefixes checks the gateway/exit role advertisement.
func TestEngineOriginatesOwnPrefixes(t *testing.T) {
	e, tr, dp := newTwoNeighborEngine(t, []netip.Prefix{pfx("10.9.0.0/24"), pfx("0.0.0.0/0")})

	e.tick(context.Background())
	sent := tr.sent[neighbor1.Addr.String()]
	if len(sent) != 1 {
		t.Fatalf("sent = %+v", sent)
	}
	got := map[string]Advertisement{}
	for _, a := range sent[0].Routes {
		got[a.Prefix.String()] = a
	}
	for _, want := range []string{"10.9.0.0/24", "0.0.0.0/0"} {
		a, ok := got[want]
		if !ok {
			t.Fatalf("origin %s not advertised: %+v", want, sent[0].Routes)
		}
		if a.SourceID != "self" || a.Metric != 0 {
			t.Fatalf("origin %s = %+v, want metric 0 from self", want, a)
		}
	}
	// Own origins never go to the dataplane.
	if len(dp.routes) != 0 {
		t.Fatalf("dataplane got own origins: %+v", dp.routes)
	}
}

// TestEngineEchoDropped ensures our own routes coming back are ignored.
func TestEngineEchoDropped(t *testing.T) {
	e, _, _ := newTwoNeighborEngine(t, nil)
	e.tick(context.Background())

	err := e.Receive(Update{SenderID: "node1", Routes: []Advertisement{
		adv("10.9.0.0/24", "self", 5, 0), // our own source id
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Routes()) != 0 {
		t.Fatalf("echo accepted: %+v", e.Routes())
	}
}

// TestEngineRetractionPropagates: when a selected route vanishes, the engine
// advertises it as unreachable.
func TestEngineRetractionPropagates(t *testing.T) {
	e, tr, _ := newTwoNeighborEngine(t, nil)

	e.tick(context.Background())
	a := adv("10.2.0.0/24", "b", 1, 10000)
	if err := e.Receive(Update{SenderID: "node1", Routes: []Advertisement{a}}); err != nil {
		t.Fatal(err)
	}
	e.tick(context.Background()) // advertises the route

	// Retract it; the next tick must advertise INF somewhere.
	if err := e.Receive(Update{SenderID: "node1", Routes: []Advertisement{
		adv("10.2.0.0/24", "b", 1, InfiniteMetric),
	}}); err != nil {
		t.Fatal(err)
	}
	tr.sent[neighbor1.Addr.String()] = nil
	tr.sent[neighbor2.Addr.String()] = nil
	e.tick(context.Background())

	found := false
	for _, us := range tr.sent {
		for _, u := range us {
			for _, sent := range u.Routes {
				if sent.Prefix == pfx("10.2.0.0/24") && sent.Metric == InfiniteMetric {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatalf("no retraction advertised: %+v", tr.sent)
	}
}

// TestStopWithdraws checks that Stop broadcasts retractions for originated
// and re-advertised routes, so neighbors drop them without waiting the TTL.
func TestStopWithdraws(t *testing.T) {
	own := netip.MustParsePrefix("192.168.9.0/24")
	learned := netip.MustParsePrefix("10.9.9.0/24")
	e, tr, _ := newTwoNeighborEngine(t, []netip.Prefix{own})

	// One tick brings the links up and advertises the originated prefix.
	e.tick(context.Background())

	// Learn a transit route via node1; it joins lastAd after the next tick.
	if err := e.Receive(Update{SenderID: "node1", Routes: []Advertisement{
		{Prefix: learned, SourceID: "node9", Seqno: 1, Metric: 1000},
	}}); err != nil {
		t.Fatalf("receive: %v", err)
	}
	e.tick(context.Background())

	e.Start(context.Background())
	e.Stop()

	// One of the trailing updates to each live neighbor must be the
	// withdrawal retracting both prefixes (a concurrent tick may append
	// regular updates around it).
	for _, addr := range []string{neighbor1.Addr.String(), neighbor2.Addr.String()} {
		updates := tr.sent[addr]
		if len(updates) == 0 {
			t.Fatalf("no updates sent to %s", addr)
		}
		found := false
		for _, u := range updates {
			got := map[netip.Prefix]Advertisement{}
			for _, adv := range u.Routes {
				got[adv.Prefix] = adv
			}
			ownAdv, ownOK := got[own]
			learnedAdv, learnedOK := got[learned]
			if ownOK && learnedOK &&
				ownAdv.Metric == InfiniteMetric && learnedAdv.Metric == InfiniteMetric {
				if ownAdv.Seqno == 0 {
					t.Fatalf("originated withdrawal seqno not set")
				}
				found = true
			}
		}
		if !found {
			t.Fatalf("no withdrawal update sent to %s", addr)
		}
	}
}

// TestEngineMultiLinkSameNode covers the multi-device model: two links
// (devices, possibly different protocols) lead to the same node ID. The
// cheaper link carries traffic; when it dies the routes survive on the
// remaining link instead of being withdrawn.
func TestEngineMultiLinkSameNode(t *testing.T) {
	peers := &fakePeers{neighbors: []Neighbor{
		{ID: "devA", NodeID: "node1", Addr: mustAddr("10.0.0.1"), Proto: "wg"},
		{ID: "devB", NodeID: "node1", Addr: mustAddr("10.0.0.9"), Proto: "awg"},
	}}
	tr := newFakeTransport()
	tr.addNode("10.0.0.1", "devA", "node1", 5*time.Millisecond)  // devA: cheap
	tr.addNode("10.0.0.9", "devB", "node1", 50*time.Millisecond) // devB: expensive
	dp := &fakeDP{}
	e := NewEngine(Config{SelfID: "self", Interval: time.Hour}, peers, tr, dp)
	e.tick(context.Background())

	a := Advertisement{Prefix: pfx("10.2.0.0/24"), SourceID: "node2", Seqno: 1, Metric: 10}
	if err := e.Receive(Update{SenderID: "node1", Routes: []Advertisement{a}}); err != nil {
		t.Fatalf("receive: %v", err)
	}
	if got := dp.routes[pfx("10.2.0.0/24")].ID; got != "devA" {
		t.Fatalf("dataplane via %q, want the cheaper devA", got)
	}

	// The cheap link dies: routes must survive via the remaining link.
	tr.links["10.0.0.1"].down = true
	e.tick(context.Background())

	routes := e.Routes()
	if len(routes) != 1 || routes[0].NextHop != "node1" {
		t.Fatalf("routes = %+v, want the node1 route to survive on devB", routes)
	}
	if got := dp.routes[pfx("10.2.0.0/24")].ID; got != "devB" {
		t.Fatalf("dataplane via %q, want devB after devA died", got)
	}

	// Both links are reported with their protocol and the shared node ID.
	var sawWG, sawAWG bool
	for _, s := range e.Neighbors() {
		if s.NodeID != "node1" {
			t.Fatalf("neighbor %+v: want node ID node1", s)
		}
		switch s.Proto {
		case "wg":
			sawWG = true
		case "awg":
			sawAWG = true
		}
	}
	if !sawWG || !sawAWG {
		t.Fatalf("links = %+v, want one wg and one awg link", e.Neighbors())
	}
}
