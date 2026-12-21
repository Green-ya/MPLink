// Package clients manages native third-party clients of a gateway node
// (Sprint 6): MikroTik routers, wg-quick endpoints, Amnezia apps. Clients
// are NOT mesh members — they hold a static tunnel address allocated from
// the node's client subnet, and the mesh learns the whole subnet as one
// originated prefix of the gateway.
package clients

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/advanced-wg/awgctrl-go/wgtypes"

	"mplink/internal/store"
)

// Client is a native endpoint registered on this node.
type Client struct {
	Name       string `json:"name"`
	Address    string `json:"address"` // allocated tunnel IP with /32 mask
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key,omitempty"`
	Endpoint   string `json:"endpoint"` // gateway endpoint shown in the client config
	// Device is the interface name of the tunnel device the client peer
	// lives on (Sprint 7: clients may use a protocol different from the
	// node's primary one). Empty means the primary device (legacy records).
	Device string `json:"device,omitempty"`
	// Routes optionally overrides the rendered config's AllowedIPs with an
	// explicit CIDR set (Sprint 8b); empty uses the node's automatic routes.
	Routes    []string `json:"routes,omitempty"`
	CreatedAt int64    `json:"created_at"`
}

// Manager allocates client addresses from the configured subnet and keeps
// the registry, optionally persisted in a store.DB.
type Manager struct {
	subnet netip.Prefix

	mu      sync.Mutex
	clients map[string]Client
	db      *store.DB // nil: in-memory only
}

// NewManager returns a Manager allocating /32s from subnet. When db is not
// nil, previously stored clients are loaded and later changes are persisted.
func NewManager(subnet netip.Prefix, db *store.DB) (*Manager, error) {
	if !subnet.Addr().Is4() {
		return nil, fmt.Errorf("clients: subnet %s: only IPv4 supported", subnet)
	}
	m := &Manager{subnet: subnet.Masked(), clients: make(map[string]Client), db: db}
	if db != nil {
		records, err := db.Clients()
		if err != nil {
			return nil, fmt.Errorf("clients: load: %w", err)
		}
		for _, r := range records {
			m.clients[r.Name] = Client(r)
		}
	}
	return m, nil
}

// Subnet returns the client subnet the manager allocates from.
func (m *Manager) Subnet() netip.Prefix { return m.subnet }

// Reload replaces the in-memory registry with the persisted records (used
// after a backup restore).
func (m *Manager) Reload() error {
	if m.db == nil {
		return nil
	}
	records, err := m.db.Clients()
	if err != nil {
		return fmt.Errorf("clients: reload: %w", err)
	}
	next := make(map[string]Client, len(records))
	for _, r := range records {
		next[r.Name] = Client(r)
	}
	m.mu.Lock()
	m.clients = next
	m.mu.Unlock()
	return nil
}

// maxClients caps the registry so a /24 cannot be exhausted by accident;
// it equals the number of usable host addresses minus the gateway (.1).
func (m *Manager) maxClients() int {
	ones := m.subnet.Bits()
	if ones > 30 {
		return 0
	}
	return 1<<(32-ones) - 3 // network, gateway, broadcast
}

// Create registers a new client: it allocates the next free address and
// generates a fresh WireGuard keypair. The private key is returned in the
// record and persisted so the config can be re-rendered later. device is
// the interface name of the tunnel device the client peer is configured
// on ("" for the primary device).
func (m *Manager) Create(name, endpoint, device string) (Client, error) {
	return m.CreateWithRoutes(name, endpoint, device, nil)
}

// CreateWithRoutes registers a new client with an optional explicit route
// set (rendered as AllowedIPs instead of the node's automatic prefixes).
func (m *Manager) CreateWithRoutes(name, endpoint, device string, routes []string) (Client, error) {
	if name == "" || len(name) > 64 {
		return Client{}, errors.New("clients: name must be 1-64 characters")
	}
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return Client{}, fmt.Errorf("clients: generate key: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[name]; ok {
		return Client{}, fmt.Errorf("clients: %q already exists", name)
	}
	addr, err := m.nextAddrLocked()
	if err != nil {
		return Client{}, err
	}
	c := Client{
		Name:       name,
		Address:    netip.PrefixFrom(addr, addr.BitLen()).String(),
		PublicKey:  key.PublicKey().String(),
		PrivateKey: key.String(),
		Endpoint:   endpoint,
		Device:     device,
		Routes:     routes,
		CreatedAt:  time.Now().Unix(),
	}
	if m.db != nil {
		if err := m.db.PutClient(store.ClientRecord(c)); err != nil {
			return Client{}, fmt.Errorf("clients: persist: %w", err)
		}
	}
	m.clients[name] = c
	return c, nil
}

// nextAddrLocked finds the first free host address, skipping the network
// address and .1 (the gateway's own address in the client subnet).
func (m *Manager) nextAddrLocked() (netip.Addr, error) {
	used := make(map[netip.Addr]bool, len(m.clients))
	for _, c := range m.clients {
		if p, err := netip.ParsePrefix(c.Address); err == nil {
			used[p.Addr()] = true
		}
	}
	base := m.subnet.Addr()
	for i := 2; ; i++ {
		addr := base
		b := addr.As4()
		v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		v += uint32(i)
		addr = netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
		if !m.subnet.Contains(addr) || i-2 >= m.maxClients() {
			return netip.Addr{}, fmt.Errorf("clients: subnet %s exhausted", m.subnet)
		}
		if !used[addr] {
			return addr, nil
		}
	}
}

// Delete removes a client from the registry (and the store).
func (m *Manager) Delete(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[name]; !ok {
		return fmt.Errorf("clients: %q not found", name)
	}
	if m.db != nil {
		if err := m.db.DeleteClient(name); err != nil {
			return fmt.Errorf("clients: persist delete: %w", err)
		}
	}
	delete(m.clients, name)
	return nil
}

// Get returns one client.
func (m *Manager) Get(name string) (Client, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[name]
	return c, ok
}

// HasPublicKey reports whether pub belongs to a registered client. The
// mesh engine uses it to keep client peers off the neighbor list: clients
// never speak the mesh protocol.
func (m *Manager) HasPublicKey(pub string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.clients {
		if c.PublicKey == pub {
			return true
		}
	}
	return false
}

// List returns all clients ordered by name.
func (m *Manager) List() []Client {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Client, 0, len(m.clients))
	for _, c := range m.clients {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// prefixToIPNet converts a netip prefix to net.IPNet; used by callers wiring
// the allocated address into the tunnel layer.
func prefixToIPNet(p netip.Prefix) net.IPNet {
	return net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// AllowedIPNet returns the client's /32 in net.IPNet form for ConfigurePeer.
func (c Client) AllowedIPNet() net.IPNet {
	p, err := netip.ParsePrefix(c.Address)
	if err != nil {
		return net.IPNet{}
	}
	return prefixToIPNet(p)
}

// Prefix returns the client's /32 as a netip prefix. Create validates the
// address, so a parse failure here means a corrupted record.
func (c Client) Prefix() netip.Prefix {
	p, _ := netip.ParsePrefix(c.Address)
	return p
}
