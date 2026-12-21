package mesh

import (
	"net/netip"
	"sync"
	"time"
)

// InfiniteMetric marks a route as unreachable (retraction).
const InfiniteMetric = ^uint32(0)

// HopPenalty is the fixed per-hop cost added to every link metric, so that
// fewer hops are preferred even when RTTs are similar.
const HopPenalty = 10000

// Advertisement is one route announcement exchanged between neighbors. The
// metric is the advertiser's own cost to reach SourceID; the receiver adds
// its link cost on top.
type Advertisement struct {
	Prefix   netip.Prefix `json:"prefix"`
	SourceID string       `json:"source_id"`
	Seqno    uint16       `json:"seqno"`
	Metric   uint32       `json:"metric"`
	// Role and Name describe the originating node (Sprint 8c); optional so
	// updates from older nodes decode cleanly.
	Role string `json:"role,omitempty"`
	Name string `json:"name,omitempty"`
}

// Route is a selected best path to a prefix.
type Route struct {
	Prefix   netip.Prefix `json:"prefix"`
	SourceID string       `json:"source_id"`
	Seqno    uint16       `json:"seqno"`
	Metric   uint32       `json:"metric"`
	NextHop  string       `json:"next_hop"` // neighbor node ID (public key)
	Role     string       `json:"role,omitempty"`
	Name     string       `json:"name,omitempty"`
}

// routeKey identifies one candidate path: to SourceID's Prefix via a
// specific neighbor.
type routeKey struct {
	prefix netip.Prefix
	source string
	via    string
}

type entry struct {
	seqno   uint16
	metric  uint32
	role    string
	name    string
	expires time.Time
}

// RouteTable stores candidate routes and selects the best per prefix.
// Feasibility follows the spec: an update is accepted when it is a
// retraction (metric INF), when no entry exists, when the seqno is newer,
// or when the seqno is equal and the metric is better.
type RouteTable struct {
	mu      sync.RWMutex
	entries map[routeKey]entry
	ttl     time.Duration
	now     func() time.Time
}

// NewRouteTable returns an empty table whose entries expire after ttl
// without refresh (the spec: 3 advertisement intervals).
func NewRouteTable(ttl time.Duration) *RouteTable {
	return &RouteTable{
		entries: make(map[routeKey]entry),
		ttl:     ttl,
		now:     time.Now,
	}
}

// withClock swaps the clock; used by tests.
func (t *RouteTable) withClock(now func() time.Time) *RouteTable {
	t.now = now
	return t
}

// Update applies an advertisement received from neighbor via, adding
// linkCost to the advertised metric. It reports whether the table changed.
func (t *RouteTable) Update(via string, adv Advertisement, linkCost uint32) bool {
	metric := addMetric(adv.Metric, linkCost)

	t.mu.Lock()
	defer t.mu.Unlock()
	key := routeKey{prefix: adv.Prefix, source: adv.SourceID, via: via}
	stored, ok := t.entries[key]
	if ok && stored.seqno == adv.Seqno && stored.metric == metric {
		// Identical information: refresh the expiry only.
		stored.expires = t.now().Add(t.ttl)
		t.entries[key] = stored
		return false
	}
	switch {
	case adv.Metric == InfiniteMetric:
		// Retractions are always feasible.
	case !ok:
		// New path.
	case adv.Seqno > stored.seqno:
		// Fresher information from the origin.
	case adv.Seqno == stored.seqno && metric < stored.metric:
		// Same generation, better cost.
	default:
		return false
	}
	t.entries[key] = entry{
		seqno:   adv.Seqno,
		metric:  metric,
		role:    adv.Role,
		name:    adv.Name,
		expires: t.now().Add(t.ttl),
	}
	return true
}

// RemoveLink drops every candidate path through neighbor via (link down).
// It reports whether anything was removed.
func (t *RouteTable) RemoveLink(via string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	removed := false
	for key := range t.entries {
		if key.via == via {
			delete(t.entries, key)
			removed = true
		}
	}
	return removed
}

// Expire drops entries not refreshed within the TTL. It reports whether
// anything was removed.
func (t *RouteTable) Expire() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	removed := false
	for key, e := range t.entries {
		if now.After(e.expires) {
			delete(t.entries, key)
			removed = true
		}
	}
	return removed
}

// Selected returns the best route per prefix. Ties are broken by neighbor
// ID for determinism; unreachable (INF) candidates never win.
func (t *RouteTable) Selected() []Route {
	t.mu.RLock()
	defer t.mu.RUnlock()
	best := make(map[netip.Prefix]Route)
	for key, e := range t.entries {
		if e.metric == InfiniteMetric {
			continue
		}
		cur, ok := best[key.prefix]
		if !ok || e.metric < cur.Metric ||
			(e.metric == cur.Metric && key.via < cur.NextHop) {
			best[key.prefix] = Route{
				Prefix:   key.prefix,
				SourceID: key.source,
				Seqno:    e.seqno,
				Metric:   e.metric,
				NextHop:  key.via,
				Role:     e.role,
				Name:     e.name,
			}
		}
	}
	routes := make([]Route, 0, len(best))
	for _, r := range best {
		routes = append(routes, r)
	}
	return routes
}

// Len returns the number of candidate entries; used by tests and metrics.
func (t *RouteTable) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.entries)
}

// addMetric adds the link cost, saturating at InfiniteMetric.
func addMetric(metric, linkCost uint32) uint32 {
	if metric == InfiniteMetric || uint64(metric)+uint64(linkCost) >= uint64(InfiniteMetric) {
		return InfiniteMetric
	}
	return metric + linkCost
}
