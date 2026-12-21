package mesh

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// Neighbor is a tunnel peer the engine can exchange routes with. A node may
// have several neighbors leading to the same remote node over different
// links (devices); they share NodeID and differ in ID (device key).
type Neighbor struct {
	ID        string     // link device ID (peer's tunnel device public key)
	NodeID    string     // stable node ID of the remote node (learned via ping)
	Addr      netip.Addr // peer tunnel IP on this link, where its API is reachable
	LocalAddr netip.Addr // our tunnel IP on this link (IPIP outer source)
	Iface     string     // local tunnel device of this link
	Proto     string     // tunnel protocol of the link: wg or awg
}

// PeerSource discovers the current tunnel neighbors.
type PeerSource interface {
	Neighbors() ([]Neighbor, error)
}

// PeerInfo is the identity a neighbor presents on its API.
type PeerInfo struct {
	ID         string   // link device ID (WireGuard public key of the tunnel device)
	NodeID     string   // stable node ID (identity key); the mesh routes by it
	Name       string   // display name
	Role       string   // routing role: node, gateway, exit, gateway+exit
	DeviceKeys []string // every tunnel device key of the node (multi-device)
}

// Transport exchanges routing data with a neighbor over the tunnel.
type Transport interface {
	// Ping measures the round-trip time to the neighbor's API and returns
	// its identity, verifying the tunnel endpoint.
	Ping(ctx context.Context, addr netip.Addr) (rtt time.Duration, info PeerInfo, err error)
	// Advertise sends one table update to the neighbor.
	Advertise(ctx context.Context, addr netip.Addr, u Update) error
}

// Update is the wire payload of a table exchange between neighbors.
type Update struct {
	SenderID string          `json:"sender_id"`
	Routes   []Advertisement `json:"routes"`
}

// Dataplane reconciles the kernel forwarding plane with the selected routes.
type Dataplane interface {
	// Sync installs routes to the given prefixes via their next-hop
	// neighbors and removes everything else the engine previously
	// installed. all lists every live neighbor, so per-peer cryptokey
	// routing (AllowedIPs) can be shrunk when a peer stops carrying routes.
	Sync(routes map[netip.Prefix]Neighbor, all []Neighbor) error
}

// Config holds the engine parameters.
type Config struct {
	SelfID   string
	Interval time.Duration // measurement + advertisement round; TTL is 3x
	Timeout  time.Duration // per-neighbor ping/advertise timeout
	// Originate lists local prefixes this node serves: its gateway role
	// (LAN subnets) or internet-exit role (0.0.0.0/0).
	Originate []netip.Prefix
	// Role and Name describe this node in originated advertisements.
	Role string
	Name string
}

// ExitNode is a reachable internet-exit node discovered from mesh routes.
type ExitNode struct {
	NodeID string `json:"node_id"`
	Name   string `json:"name,omitempty"`
	Addr   string `json:"addr"` // tunnel IP where the exit node's API listens
}

// NeighborStatus describes one link for the UI and metrics.
type NeighborStatus struct {
	ID        string `json:"id"`
	NodeID    string `json:"node_id,omitempty"`
	Name      string `json:"name,omitempty"`
	Role      string `json:"role,omitempty"`
	Addr      string `json:"addr"`
	Proto     string `json:"proto,omitempty"`
	RTTus     int64  `json:"rtt_us"`
	Up        bool   `json:"up"`
	LastError string `json:"error,omitempty"`
}

type linkState struct {
	addr      netip.Addr
	localAddr netip.Addr
	iface     string
	nodeID    string
	proto     string
	name      string
	role      string
	rtt       *EWMA
	up        bool
	lastErr   string
}

// Engine runs the periodic routing loop: measure links, exchange tables,
// select routes, reconcile the dataplane.
type Engine struct {
	cfg   Config
	table *RouteTable
	peers PeerSource
	tr    Transport
	dp    Dataplane

	mu     sync.Mutex
	links  map[string]*linkState
	seqno  uint16
	lastAd map[netip.Prefix]Advertisement // last advertised per prefix, for retractions

	stopCh chan struct{}
	doneCh chan struct{}
}

// NewEngine builds an engine. TTL follows the spec: 3 advertisement intervals.
func NewEngine(cfg Config, peers PeerSource, tr Transport, dp Dataplane) *Engine {
	if cfg.Interval <= 0 {
		cfg.Interval = 10 * time.Second
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	return &Engine{
		cfg:    cfg,
		table:  NewRouteTable(3 * cfg.Interval),
		peers:  peers,
		tr:     tr,
		dp:     dp,
		links:  make(map[string]*linkState),
		lastAd: make(map[netip.Prefix]Advertisement),
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
}

// Start launches the routing loop until Stop or context cancellation.
func (e *Engine) Start(ctx context.Context) {
	go func() {
		defer close(e.doneCh)
		ticker := time.NewTicker(e.cfg.Interval)
		defer ticker.Stop()
		e.tick(ctx)
		for {
			select {
			case <-ctx.Done():
				return
			case <-e.stopCh:
				return
			case <-ticker.C:
				e.tick(ctx)
			}
		}
	}()
}

// Stop halts the routing loop, first broadcasting a final withdrawal: every
// originated prefix and every route this node was re-advertising is
// retracted with an infinite metric, so neighbors drop them immediately
// instead of waiting out the TTL.
func (e *Engine) Stop() {
	e.withdraw()
	close(e.stopCh)
	<-e.doneCh
}

// withdraw sends one best-effort retraction update to every live neighbor.
func (e *Engine) withdraw() {
	e.mu.Lock()
	seqno := e.seqno + 1
	ads := make([]Advertisement, 0, len(e.cfg.Originate)+len(e.lastAd))
	for _, p := range e.cfg.Originate {
		ads = append(ads, Advertisement{
			Prefix: p, SourceID: e.cfg.SelfID, Seqno: seqno, Metric: InfiniteMetric,
		})
	}
	for p, old := range e.lastAd {
		if old.SourceID == e.cfg.SelfID {
			continue // already retracted above
		}
		ads = append(ads, Advertisement{
			Prefix: p, SourceID: old.SourceID, Seqno: old.Seqno, Metric: InfiniteMetric,
		})
	}
	targets := make([]netip.Addr, 0, len(e.links))
	for _, l := range e.links {
		if l.up {
			targets = append(targets, l.addr)
		}
	}
	e.mu.Unlock()

	if len(ads) == 0 || len(targets) == 0 {
		return
	}
	u := Update{SenderID: e.cfg.SelfID, Routes: ads}
	for _, addr := range targets {
		ctx, cancel := context.WithTimeout(context.Background(), e.cfg.Timeout)
		_ = e.tr.Advertise(ctx, addr, u) // best effort: the node is going away
		cancel()
	}
}

// tick runs one measurement + advertisement round. Split out for tests.
func (e *Engine) tick(ctx context.Context) {
	neighbors, err := e.peers.Neighbors()
	if err != nil {
		return // keep the old view this round
	}

	e.mu.Lock()
	// Register new neighbors, drop gone ones.
	seen := make(map[string]bool, len(neighbors))
	for _, n := range neighbors {
		seen[n.ID] = true
		if l, ok := e.links[n.ID]; !ok {
			e.links[n.ID] = &linkState{
				addr: n.Addr, localAddr: n.LocalAddr, iface: n.Iface,
				nodeID: n.NodeID, proto: n.Proto, rtt: NewEWMA(0.4),
			}
		} else {
			l.addr = n.Addr
			l.localAddr = n.LocalAddr
			l.iface = n.Iface
			l.proto = n.Proto
			if n.NodeID != "" {
				l.nodeID = n.NodeID
			}
		}
	}
	for id := range e.links {
		if !seen[id] {
			nodeID := e.links[id].nodeID
			delete(e.links, id)
			e.removeNodeRoutesLocked(nodeID)
		}
	}
	e.mu.Unlock()

	// Measure every link.
	for _, n := range neighbors {
		pingCtx, cancel := context.WithTimeout(ctx, e.cfg.Timeout)
		rtt, info, err := e.tr.Ping(pingCtx, n.Addr)
		cancel()
		e.mu.Lock()
		link := e.links[n.ID]
		if link == nil {
			e.mu.Unlock()
			continue
		}
		// The pinged device must be one the neighbor actually runs (its
		// key is among the neighbor's device keys), and the node behind it
		// must not change identity; a mismatch means the endpoint was
		// re-purposed.
		known := info.ID == n.ID
		for _, k := range info.DeviceKeys {
			if k == n.ID {
				known = true
				break
			}
		}
		mismatch := err != nil || !known ||
			(link.nodeID != "" && info.NodeID != "" && info.NodeID != link.nodeID)
		if mismatch {
			if err != nil {
				link.lastErr = err.Error()
			} else if !known {
				link.lastErr = "peer API identity does not match the tunnel device key"
			} else {
				link.lastErr = "node ID changed behind the same tunnel device key"
			}
			if link.up {
				link.up = false
				e.removeNodeRoutesLocked(link.nodeID)
			}
		} else {
			link.up = true
			link.lastErr = ""
			link.nodeID = info.NodeID
			link.name = info.Name
			link.role = info.Role
			link.rtt.Add(float64(rtt.Microseconds()))
		}
		e.mu.Unlock()
	}

	e.table.Expire()

	// Bump the origin seqno and advertise to every live neighbor.
	e.mu.Lock()
	e.seqno++
	seqno := e.seqno
	e.mu.Unlock()

	selected := e.table.Selected()
	advSet := make(map[netip.Prefix]Advertisement, len(selected)+len(e.cfg.Originate))
	for _, p := range e.cfg.Originate {
		advSet[p] = Advertisement{
			Prefix: p, SourceID: e.cfg.SelfID, Seqno: seqno, Metric: 0,
			Role: e.cfg.Role, Name: e.cfg.Name,
		}
	}
	for _, r := range selected {
		advSet[r.Prefix] = Advertisement{
			Prefix: r.Prefix, SourceID: r.SourceID, Seqno: r.Seqno, Metric: r.Metric,
			Role: r.Role, Name: r.Name,
		}
	}

	// Retractions: prefixes advertised before but gone now.
	var retracted []Advertisement
	e.mu.Lock()
	for p, old := range e.lastAd {
		if _, ok := advSet[p]; !ok {
			retracted = append(retracted, Advertisement{
				Prefix: p, SourceID: old.SourceID, Seqno: old.Seqno, Metric: InfiniteMetric,
			})
		}
	}
	e.lastAd = advSet
	e.mu.Unlock()

	for _, n := range neighbors {
		e.mu.Lock()
		link := e.links[n.ID]
		up := link != nil && link.up
		nodeID := ""
		if link != nil {
			nodeID = link.nodeID
		}
		e.mu.Unlock()
		if !up {
			continue
		}
		u := Update{SenderID: e.cfg.SelfID}
		for _, adv := range advSet {
			// Split horizon: never advertise a route back to its next hop.
			if r, ok := routeByPrefix(selected, adv.Prefix); ok && nodeID != "" && r.NextHop == nodeID {
				continue
			}
			u.Routes = append(u.Routes, adv)
		}
		u.Routes = append(u.Routes, retracted...)
		advCtx, cancel := context.WithTimeout(ctx, e.cfg.Timeout)
		_ = e.tr.Advertise(advCtx, n.Addr, u) // best effort; TTL covers failures
		cancel()
	}

	e.syncDataplane(selected, neighbors)
}

// removeNodeRoutesLocked drops routes via the given node ID unless another
// link to the same node is still up (multi-link nodes survive single-link
// failures). Caller holds e.mu.
func (e *Engine) removeNodeRoutesLocked(nodeID string) {
	if nodeID == "" {
		return
	}
	for _, l := range e.links {
		if l.nodeID == nodeID && l.up {
			return // another live link to the same node keeps its routes
		}
	}
	e.table.RemoveLink(nodeID)
}

// linkToNodeLocked returns the best (lowest-cost) up link to the node ID,
// or nil. Caller holds e.mu.
func (e *Engine) linkToNodeLocked(nodeID string) *linkState {
	var best *linkState
	var bestCost uint32
	for _, l := range e.links {
		if l.nodeID != nodeID || !l.up {
			continue
		}
		if c := linkCost(l); best == nil || c < bestCost {
			best, bestCost = l, c
		}
	}
	return best
}

// Receive applies an update from a neighbor. It is called by the API layer.
// The sender is identified by its stable node ID; any of its links may
// carry the update.
func (e *Engine) Receive(u Update) error {
	e.mu.Lock()
	var link *linkState
	for _, l := range e.links {
		if l.nodeID == u.SenderID {
			link = l
			break
		}
	}
	e.mu.Unlock()
	if link == nil {
		return &UnknownNeighborError{ID: u.SenderID}
	}
	cost := linkCost(link)
	for _, adv := range u.Routes {
		if adv.SourceID == e.cfg.SelfID {
			continue // our own route coming back
		}
		e.table.Update(u.SenderID, adv, cost)
	}
	e.syncDataplane(e.table.Selected(), e.neighborList())
	return nil
}

// UnknownNeighborError reports an update from a node that is not a tunnel peer.
type UnknownNeighborError struct{ ID string }

// Error implements error.
func (e *UnknownNeighborError) Error() string { return "mesh: unknown neighbor " + e.ID }

// Routes returns the currently selected routes.
func (e *Engine) Routes() []Route {
	return e.table.Selected()
}

// Originated returns the prefixes this node serves.
func (e *Engine) Originated() []netip.Prefix {
	return e.cfg.Originate
}

// ExitNodes returns the internet-exit nodes currently reachable through the
// mesh (including this node when it originates a default route). Every mesh
// node originates its own tunnel /32 host route, which identifies the API
// address of a remote exit.
func (e *Engine) ExitNodes() []ExitNode {
	selected := e.table.Selected()
	var out []ExitNode
	for _, r := range selected {
		if r.Prefix.String() != "0.0.0.0/0" {
			continue
		}
		if r.SourceID == e.cfg.SelfID {
			for _, p := range e.cfg.Originate {
				if p.Bits() == p.Addr().BitLen() {
					out = append(out, ExitNode{NodeID: r.SourceID, Name: e.cfg.Name, Addr: p.Addr().String()})
					break
				}
			}
			continue
		}
		for _, host := range selected {
			if host.SourceID == r.SourceID && host.Prefix.Bits() == host.Prefix.Addr().BitLen() {
				out = append(out, ExitNode{NodeID: r.SourceID, Name: r.Name, Addr: host.Prefix.Addr().String()})
				break
			}
		}
	}
	return out
}

// Neighbors returns the link states for the UI and metrics.
func (e *Engine) Neighbors() []NeighborStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]NeighborStatus, 0, len(e.links))
	for id, l := range e.links {
		st := NeighborStatus{
			ID: id, NodeID: l.nodeID, Name: l.name, Role: l.role,
			Addr: l.addr.String(), Proto: l.proto, Up: l.up, LastError: l.lastErr,
		}
		if v, ok := l.rtt.Value(); ok {
			st.RTTus = int64(v)
		}
		out = append(out, st)
	}
	return out
}

// neighborList snapshots the current neighbors.
func (e *Engine) neighborList() []Neighbor {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Neighbor, 0, len(e.links))
	for id, l := range e.links {
		out = append(out, Neighbor{
			ID: id, NodeID: l.nodeID, Addr: l.addr,
			LocalAddr: l.localAddr, Iface: l.iface, Proto: l.proto,
		})
	}
	return out
}

// syncDataplane maps selected routes to the best live link of their next-hop
// node and reconciles. Next hops are node IDs; several links may lead to the
// same node, the lowest-cost up link carries the traffic.
func (e *Engine) syncDataplane(selected []Route, neighbors []Neighbor) {
	if e.dp == nil {
		return
	}
	routes := make(map[netip.Prefix]Neighbor, len(selected))
	e.mu.Lock()
	for _, r := range selected {
		l := e.linkToNodeLocked(r.NextHop)
		if l == nil {
			continue
		}
		// Find the device ID of this link (links map is keyed by it).
		for id, cand := range e.links {
			if cand == l {
				routes[r.Prefix] = Neighbor{
					ID: id, NodeID: r.NextHop, Addr: l.addr,
					LocalAddr: l.localAddr, Iface: l.iface, Proto: l.proto,
				}
				break
			}
		}
	}
	e.mu.Unlock()
	_ = e.dp.Sync(routes, neighbors) // errors are retried on the next change
}

// linkCost computes the metric of a link: ewma_rtt_us + HopPenalty. Without
// samples yet it costs two penalties, preferring measured links.
func linkCost(l *linkState) uint32 {
	if v, ok := l.rtt.Value(); ok {
		return uint32(v) + HopPenalty
	}
	return 2 * HopPenalty
}

// routeByPrefix finds a selected route by prefix.
func routeByPrefix(routes []Route, p netip.Prefix) (Route, bool) {
	for _, r := range routes {
		if r.Prefix == p {
			return r, true
		}
	}
	return Route{}, false
}
