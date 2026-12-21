// Package node manages the node's tunnel devices (Sprint 7): one primary
// device (the -proto startup device carrying the identity address and
// legacy pairing), one link device per paired peer link, and dedicated
// per-protocol client devices for native clients — so a single node can
// speak WireGuard to one neighbor and AmneziaWG to another at the same
// time, and serve clients of either protocol.
package node

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/advanced-wg/awgctrl-go/wgtypes"

	"mplink/internal/pairing"
	"mplink/internal/store"
	"mplink/internal/tunnel"
)

// ErrPort marks unusable listen-port requests: out of range, already bound
// by another device, or mismatched with an existing device. Callers map it
// to a client (4xx) error.
var ErrPort = errors.New("unusable listen port")

// ErrLinkNotFound marks a lookup for a pairing link ID with no device.
var ErrLinkNotFound = errors.New("link not found")

// Device is a live tunnel device with its persisted record.
type Device struct {
	store.DeviceRecord
	Driver tunnel.TunnelDriver
	// Warning carries a non-fatal configuration note (e.g. the peer's
	// endpoint did not resolve, so the peer waits for the remote side to
	// initiate the handshake).
	Warning string
}

// AWGParams decodes the record's AmneziaWG parameters (nil for wg devices).
func (d *Device) AWGParams() *pairing.AWGParams {
	if d.AWG == "" {
		return nil
	}
	var p pairing.AWGParams
	if err := json.Unmarshal([]byte(d.AWG), &p); err != nil {
		return nil
	}
	return &p
}

// ClientDevice reports whether the device is a dedicated native-client
// listener (Sprint 7): not the primary device and not bound to a pairing
// link. Client devices carry native-client peers of one protocol, so a
// node whose primary protocol is wg can still serve AmneziaWG clients.
func (d *Device) ClientDevice() bool {
	return !d.Primary && d.LinkID == ""
}

// Manager owns the node's devices: creation, restore, persistence.
type Manager struct {
	db       *store.DB
	pool     netip.Prefix // link address pool; the node owns one /24 slice of it
	slice    netip.Prefix // this node's /24 slice of pool (from the node ID hash)
	basePort int          // primary device listen port; links take following ports

	// revive builds a live device from a record; a field so tests can stub
	// out the netlink layer.
	revive func(store.DeviceRecord) (*Device, error)

	mu      sync.Mutex
	devices map[string]*Device // by interface name
}

// NewManager builds a device manager. pool is the link address pool; the
// node claims the /24 slice of it selected by hashing nodeID, so
// independently allocated link addresses stay unique across the mesh (a
// slice collision shows up as a loud apply error, not a silent conflict).
// basePort is the primary device's UDP listen port (links take the next
// free ports above it).
func NewManager(db *store.DB, pool netip.Prefix, basePort int, nodeID string) *Manager {
	m := &Manager{db: db, pool: pool, basePort: basePort, devices: make(map[string]*Device)}
	m.slice = nodeSlice(pool, nodeID)
	m.revive = reviveDevice
	return m
}

// nodeSlice picks the node's /24 slice of the link pool by hashing the node
// ID. Pools smaller than /24 are used whole.
func nodeSlice(pool netip.Prefix, nodeID string) netip.Prefix {
	if pool.Bits() >= 24 {
		return pool
	}
	slices := 1 << (24 - pool.Bits())
	idx := int(crc32.ChecksumIEEE([]byte(nodeID)) % uint32(slices))
	addr := pool.Masked().Addr()
	for i := 0; i < idx; i++ {
		for j := 0; j < 256; j++ {
			addr = addr.Next()
		}
	}
	return netip.PrefixFrom(addr, 24)
}

// SetReviveForTest replaces the device revival function (the netlink
// layer) so API and manager tests can run without privileges.
func (m *Manager) SetReviveForTest(fn func(store.DeviceRecord) (*Device, error)) {
	m.revive = fn
}

// NewLinkID returns a random pairing link identifier.
func NewLinkID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Restore recreates all persisted devices after a restart. Devices that
// fail to come up are skipped (their records stay for inspection); the
// first error is returned so the caller can log it.
func (m *Manager) Restore() error {
	recs, err := m.db.Devices()
	if err != nil {
		return err
	}
	var firstErr error
	for _, rec := range recs {
		dev, err := m.revive(rec)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("restore device %s: %w", rec.Name, err)
			}
			continue
		}
		m.mu.Lock()
		m.devices[dev.Name] = dev
		m.mu.Unlock()
	}
	return firstErr
}

// Reload closes all live devices and recreates them from the persisted
// records (used after a backup restore replaces the device set).
func (m *Manager) Reload() error {
	m.mu.Lock()
	for _, dev := range m.devices {
		_ = dev.Driver.Close(dev.Name)
	}
	m.devices = make(map[string]*Device)
	m.mu.Unlock()
	return m.Restore()
}

// revive builds the live device from a record: driver with the stored key,
// interface, address and (when paired) the peer.
func reviveDevice(rec store.DeviceRecord) (*Device, error) {
	key, err := wgtypes.ParseKey(rec.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	drv, err := newDriver(rec, key)
	if err != nil {
		return nil, err
	}
	if err := drv.CreateDevice(rec.Name); err != nil {
		drv.Close(rec.Name)
		return nil, fmt.Errorf("create device: %w", err)
	}
	prefix, err := netip.ParsePrefix(rec.Address)
	if err != nil && rec.Address != "" {
		drv.Close(rec.Name)
		return nil, fmt.Errorf("parse address: %w", err)
	}
	if rec.Address != "" {
		if err := drv.AssignAddress(rec.Name, ipnetOf(prefix)); err != nil {
			drv.Close(rec.Name)
			return nil, fmt.Errorf("assign address: %w", err)
		}
	}
	var warning string
	if rec.PeerPubKey != "" {
		rec, warning, err = configurePeerFallback(drv, rec)
		if err != nil {
			drv.Close(rec.Name)
			return nil, fmt.Errorf("configure peer: %w", err)
		}
	}
	return &Device{DeviceRecord: rec, Driver: drv, Warning: warning}, nil
}

// configurePeerFallback installs the link peer; when the peer's endpoint
// cannot be resolved from this host (typical for a NATed peer behind Docker
// DNS paired with a public VPS), it configures the peer without an endpoint
// so this side waits for the remote handshake instead of failing.
func configurePeerFallback(drv tunnel.TunnelDriver, rec store.DeviceRecord) (store.DeviceRecord, string, error) {
	err := configureLinkPeer(drv, rec)
	if err == nil {
		return rec, "", nil
	}
	if rec.PeerEndpoint != "" && errors.Is(err, tunnel.ErrResolveEndpoint) {
		badEndpoint := rec.PeerEndpoint
		rec.PeerEndpoint = ""
		if retryErr := configureLinkPeer(drv, rec); retryErr != nil {
			return rec, "", retryErr
		}
		return rec, fmt.Sprintf("peer endpoint %q did not resolve; configured without endpoint — waiting for the remote node to dial in", badEndpoint), nil
	}
	return rec, "", err
}

// newDriver builds the protocol driver for a record around the given key.
func newDriver(rec store.DeviceRecord, key wgtypes.Key) (tunnel.TunnelDriver, error) {
	switch rec.Proto {
	case pairing.ProtoWG:
		return tunnel.NewWGDriverWithKey(rec.ListenPort, key)
	case pairing.ProtoAWG:
		var params pairing.AWGParams
		if rec.AWG != "" {
			if err := json.Unmarshal([]byte(rec.AWG), &params); err != nil {
				return nil, fmt.Errorf("decode awg params: %w", err)
			}
		}
		return tunnel.NewAWGDriverWithKey(rec.ListenPort, key, tunnel.AWGParams(params))
	default:
		return nil, fmt.Errorf("unknown proto %q", rec.Proto)
	}
}

// configureLinkPeer installs the record's peer on the live device.
func configureLinkPeer(drv tunnel.TunnelDriver, rec store.DeviceRecord) error {
	prefix, err := netip.ParsePrefix(rec.PeerAddr)
	if err != nil {
		return fmt.Errorf("parse peer address: %w", err)
	}
	return drv.ConfigurePeer(rec.Name, tunnel.Peer{
		PublicKey: rec.PeerPubKey,
		Endpoint:  rec.PeerEndpoint,
		AllowedIP: ipnetOf(prefix),
	})
}

// EnsurePrimary creates the primary device on first use (or returns the
// persisted one). tunnelAddr is the node's identity address prefix assigned
// to this device (empty for a pairing-only node); awgParams is required for awg.
func (m *Manager) EnsurePrimary(name, proto string, listenPort int, tunnelAddr string, awgParams *pairing.AWGParams) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, dev := range m.devices {
		if dev.Primary {
			return dev, nil
		}
	}

	rec := store.DeviceRecord{
		Name:       name,
		Proto:      proto,
		Address:    tunnelAddr,
		ListenPort: listenPort,
		Primary:    true,
		CreatedAt:  time.Now().Unix(),
	}
	if awgParams != nil {
		data, err := json.Marshal(awgParams)
		if err != nil {
			return nil, err
		}
		rec.AWG = string(data)
	}
	if err := m.fillKeys(&rec); err != nil {
		return nil, err
	}

	dev, err := m.revive(rec)
	if err != nil {
		return nil, err
	}
	if err := m.db.PutDevice(rec); err != nil {
		dev.Driver.Close(rec.Name)
		return nil, err
	}
	m.devices[rec.Name] = dev
	return dev, nil
}

// CreateLink allocates a new link device for the given protocol: a free
// /32 from the pool (own and peer addresses of existing links are skipped),
// the next free interface name, and the requested UDP listen port (0 picks
// the next free port above the base port). linkID ties the device to a
// pairing exchange; the peer is configured later by ApplyToken.
func (m *Manager) CreateLink(proto, linkID string, awgParams *pairing.AWGParams, port int) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	addr, err := m.freeAddrLocked()
	if err != nil {
		return nil, err
	}
	return m.newLinkLocked(proto, linkID, addr, awgParams, port)
}

// EnsureClientDevice returns the device native clients of the given
// protocol attach to: the primary device when its protocol matches, else
// the dedicated client device of that protocol, created and persisted on
// first use. port selects the listen port of a newly created device (0 =
// auto); asking for a specific port on an already existing device is an
// error when it does not match. Client devices have no link-pool address —
// client addresses come from the client subnet — so they never consume
// link address space.
func (m *Manager) EnsureClientDevice(proto string, awgParams *pairing.AWGParams, port int) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, dev := range m.devices {
		if dev.Primary && dev.Proto == proto {
			return dev, checkExistingPort(dev, port)
		}
	}
	for _, dev := range m.devices {
		if dev.ClientDevice() && dev.Proto == proto {
			return dev, checkExistingPort(dev, port)
		}
	}

	name, autoPort := m.freeNamePortLocked()
	if port == 0 {
		port = autoPort
	} else if err := m.checkPortLocked(port); err != nil {
		return nil, err
	}
	rec := store.DeviceRecord{
		Name:       name,
		Proto:      proto,
		ListenPort: port,
		CreatedAt:  time.Now().Unix(),
	}
	if awgParams != nil {
		data, err := json.Marshal(awgParams)
		if err != nil {
			return nil, err
		}
		rec.AWG = string(data)
	}
	if err := m.fillKeys(&rec); err != nil {
		return nil, err
	}

	dev, err := m.revive(rec)
	if err != nil {
		return nil, err
	}
	if err := m.db.PutDevice(rec); err != nil {
		dev.Driver.Close(rec.Name)
		return nil, err
	}
	m.devices[rec.Name] = dev
	return dev, nil
}

// checkExistingPort validates a caller-requested listen port against an
// already existing device.
func checkExistingPort(dev *Device, port int) error {
	if port != 0 && port != dev.ListenPort {
		return fmt.Errorf("%w: device %s already listens on %d, cannot move it to %d",
			ErrPort, dev.Name, dev.ListenPort, port)
	}
	return nil
}

// checkPortLocked validates a requested listen port: in range and not used
// by another device. Caller holds mu.
func (m *Manager) checkPortLocked(port int) error {
	return m.checkPortExceptLocked(port, nil)
}

// checkPortExceptLocked validates port, ignoring the given device. Caller
// holds mu.
func (m *Manager) checkPortExceptLocked(port int, self *Device) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%w: %d out of range (1-65535)", ErrPort, port)
	}
	for _, dev := range m.devices {
		if dev != self && dev.ListenPort == port {
			return fmt.Errorf("%w: %d already used by device %s", ErrPort, port, dev.Name)
		}
	}
	return nil
}

// ApplyToken completes a pairing link: it finds (or creates) the link
// device and installs the token's peer on it. The token must carry a link
// ID and the issuer's link address (a /32 from the issuer's pool); the
// applying side takes a /32 from its own pool — the two ends of a link
// never share a subnet, so independently allocated addresses cannot
// collide. port selects the listen port of a newly created device (0 =
// auto). Legacy tokens are handled by the caller against the primary
// device.
func (m *Manager) ApplyToken(tok pairing.Token, port int) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, d := range m.devices {
		if d.LinkID == tok.Link {
			if d.Proto != tok.Proto || awgParamsChanged(d, tok.AWG) {
				var err error
				d, err = m.reconfigureLinkLocked(d, tok.Proto, port, tok.AWG)
				if err != nil {
					return nil, err
				}
			} else if err := checkExistingPort(d, port); err != nil {
				return nil, err
			}
			return m.setPeerLocked(d, tok)
		}
	}

	issuer, err := netip.ParsePrefix(tok.Address)
	if err != nil {
		return nil, fmt.Errorf("parse token address: %w", err)
	}
	addr, err := m.freeAddrLocked()
	if err != nil {
		return nil, err
	}
	// A slice collision with the issuer must not give both ends the same
	// address; take the next free one.
	for addr == issuer.Addr() {
		addr = addr.Next()
		if !m.slice.Contains(addr) {
			return nil, fmt.Errorf("link address slice %s exhausted", m.slice)
		}
	}
	dev, err := m.newLinkLocked(tok.Proto, tok.Link, addr, tok.AWG, port)
	if err != nil {
		return nil, err
	}
	return m.setPeerLocked(dev, tok)
}

// newLinkLocked creates, persists and registers a link device. port is the
// requested listen port (0 = next free). Caller holds mu.
func (m *Manager) newLinkLocked(proto, linkID string, addr netip.Addr, awgParams *pairing.AWGParams, port int) (*Device, error) {
	name, autoPort := m.freeNamePortLocked()
	if port == 0 {
		port = autoPort
	} else if err := m.checkPortLocked(port); err != nil {
		return nil, err
	}
	rec := store.DeviceRecord{
		Name:       name,
		LinkID:     linkID,
		Proto:      proto,
		Address:    netip.PrefixFrom(addr, addr.BitLen()).String(),
		ListenPort: port,
		CreatedAt:  time.Now().Unix(),
	}
	if awgParams != nil {
		data, err := json.Marshal(awgParams)
		if err != nil {
			return nil, err
		}
		rec.AWG = string(data)
	}
	if err := m.fillKeys(&rec); err != nil {
		return nil, err
	}

	dev, err := m.revive(rec)
	if err != nil {
		return nil, err
	}
	if err := m.db.PutDevice(rec); err != nil {
		dev.Driver.Close(rec.Name)
		return nil, err
	}
	m.devices[rec.Name] = dev
	return dev, nil
}

// setPeerLocked installs the token's peer on the device and persists it.
// Caller holds mu.
func (m *Manager) setPeerLocked(dev *Device, tok pairing.Token) (*Device, error) {
	rec := dev.DeviceRecord
	rec.PeerPubKey = tok.PubKey
	rec.PeerEndpoint = tok.Endpoint
	rec.PeerNodeID = tok.NID
	rec.PeerName = tok.Name
	prefix, err := netip.ParsePrefix(tok.Address)
	if err != nil {
		return nil, fmt.Errorf("parse token address: %w", err)
	}
	rec.PeerAddr = netip.PrefixFrom(prefix.Addr(), prefix.Addr().BitLen()).String()
	rec, warning, err := configurePeerFallback(dev.Driver, rec)
	if err != nil {
		return nil, err
	}
	if err := m.db.PutDevice(rec); err != nil {
		return nil, err
	}
	dev.DeviceRecord = rec
	dev.Warning = warning
	return dev, nil
}

// DeleteLink removes the link device, its kernel interface (with its peers
// and connected routes) and its persisted record.
func (m *Manager) DeleteLink(linkID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for name, dev := range m.devices {
		if linkID == "" || dev.LinkID != linkID {
			continue
		}
		if err := dev.Driver.DeleteDevice(name); err != nil {
			return err
		}
		if err := m.db.DeleteDevice(name); err != nil {
			return fmt.Errorf("delete device record: %w", err)
		}
		delete(m.devices, name)
		return nil
	}
	return fmt.Errorf("%w: %q", ErrLinkNotFound, linkID)
}

// UpdatePeerEndpoint updates the remote peer's UDP endpoint on a paired link
// device and persists it. An empty endpoint clears it so this side waits for
// the remote node to dial in.
func (m *Manager) UpdatePeerEndpoint(linkID, endpoint string) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, dev := range m.devices {
		if linkID == "" || dev.LinkID != linkID {
			continue
		}
		if dev.PeerPubKey == "" {
			return nil, fmt.Errorf("link %q has no peer yet", linkID)
		}
		rec := dev.DeviceRecord
		rec.PeerEndpoint = endpoint
		rec, warning, err := configurePeerFallback(dev.Driver, rec)
		if err != nil {
			return nil, err
		}
		if err := m.db.PutDevice(rec); err != nil {
			return nil, err
		}
		dev.DeviceRecord = rec
		dev.Warning = warning
		return dev, nil
	}
	return nil, fmt.Errorf("%w: %q", ErrLinkNotFound, linkID)
}

// ReconfigureLink changes a link device's protocol and/or listen port by
// recreating the kernel interface in place (keeping the device keypair and
// link address) and persists the change. port == 0 keeps the current port.
// On revival failure it rolls back to the previous configuration.
func (m *Manager) ReconfigureLink(linkID, proto string, port int, awgParams *pairing.AWGParams) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, dev := range m.devices {
		if linkID != "" && dev.LinkID == linkID {
			return m.reconfigureLinkLocked(dev, proto, port, awgParams)
		}
	}
	return nil, fmt.Errorf("%w: %q", ErrLinkNotFound, linkID)
}

// reconfigureLinkLocked recreates an existing link device with a new proto
// and/or port. Caller holds mu.
func (m *Manager) reconfigureLinkLocked(dev *Device, proto string, port int, awgParams *pairing.AWGParams) (*Device, error) {
	if proto != pairing.ProtoWG && proto != pairing.ProtoAWG {
		return nil, fmt.Errorf("unknown proto %q", proto)
	}
	if port == 0 {
		port = dev.ListenPort
	}
	if proto == dev.Proto && port == dev.ListenPort && !awgParamsChanged(dev, awgParams) {
		return dev, nil
	}
	if err := m.checkPortExceptLocked(port, dev); err != nil {
		return nil, err
	}

	oldRec := dev.DeviceRecord
	rec := oldRec
	rec.Proto = proto
	rec.ListenPort = port
	if proto == pairing.ProtoAWG {
		params := awgParams
		if params == nil {
			if dev.Proto == pairing.ProtoAWG {
				params = dev.AWGParams()
			} else {
				return nil, errors.New("amnezia params required when switching a link to awg")
			}
		}
		data, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		rec.AWG = string(data)
	} else {
		rec.AWG = ""
	}

	rollback := func() {
		if oldDev, rbErr := m.revive(oldRec); rbErr == nil {
			m.devices[oldRec.Name] = oldDev
		}
	}
	if err := dev.Driver.DeleteDevice(dev.Name); err != nil {
		return nil, err
	}
	newDev, err := m.revive(rec)
	if err != nil {
		rollback()
		return nil, fmt.Errorf("recreate link device %s as %s/%d: %w", dev.Name, proto, port, err)
	}
	if err := m.db.PutDevice(rec); err != nil {
		_ = newDev.Driver.DeleteDevice(newDev.Name)
		rollback()
		return nil, err
	}
	m.devices[rec.Name] = newDev
	return newDev, nil
}

// awgParamsChanged reports whether a token carries AWG parameters that
// differ from the live device's (so re-issuing a link with fresh padding
// or magic headers is applied on both ends).
func awgParamsChanged(d *Device, p *pairing.AWGParams) bool {
	if d.Proto != pairing.ProtoAWG || p == nil {
		return false
	}
	cur := d.AWGParams()
	if cur == nil {
		return true
	}
	return *cur != *p
}

// fillKeys generates and sets the device keypair on the record.
func (m *Manager) fillKeys(rec *store.DeviceRecord) error {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return err
	}
	rec.PublicKey = key.PublicKey().String()
	rec.PrivateKey = key.String()
	return nil
}

// Get returns the device with the given interface name.
func (m *Manager) Get(name string) (*Device, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	dev, ok := m.devices[name]
	return dev, ok
}

// GetByLink returns the device serving the given pairing link ID.
func (m *Manager) GetByLink(linkID string) (*Device, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, dev := range m.devices {
		if dev.LinkID == linkID {
			return dev, true
		}
	}
	return nil, false
}

// Primary returns the primary device, if one exists.
func (m *Manager) Primary() (*Device, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, dev := range m.devices {
		if dev.Primary {
			return dev, true
		}
	}
	return nil, false
}

// Devices returns all live devices sorted by interface name.
func (m *Manager) Devices() []*Device {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Device, 0, len(m.devices))
	for _, dev := range m.devices {
		out = append(out, dev)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// freeAddrLocked picks the first free address in the node's slice, skipping
// addresses used by own link devices AND by their peers (a peer address
// learned from a token must never collide with a future own address).
// Caller holds mu.
func (m *Manager) freeAddrLocked() (netip.Addr, error) {
	used := make(map[netip.Addr]bool, 2*len(m.devices))
	for _, dev := range m.devices {
		if p, err := netip.ParsePrefix(dev.Address); err == nil {
			used[p.Addr()] = true
		}
		if p, err := netip.ParsePrefix(dev.PeerAddr); err == nil {
			used[p.Addr()] = true
		}
	}
	addr := m.slice.Masked().Addr().Next() // skip the slice base
	for m.slice.Contains(addr) {
		if !used[addr] {
			return addr, nil
		}
		addr = addr.Next()
	}
	return netip.Addr{}, fmt.Errorf("link address slice %s exhausted", m.slice)
}

// freeNamePortLocked picks the next free mplN name and listen port.
// Caller holds mu.
func (m *Manager) freeNamePortLocked() (string, int) {
	usedPort := map[int]bool{m.basePort: true}
	maxN := 0
	for _, dev := range m.devices {
		usedPort[dev.ListenPort] = true
		if len(dev.Name) > 3 && dev.Name[:3] == "mpl" {
			if n, err := strconv.Atoi(dev.Name[3:]); err == nil && n > maxN {
				maxN = n
			}
		}
	}
	port := m.basePort + 1
	for usedPort[port] {
		port++
	}
	return "mpl" + strconv.Itoa(maxN+1), port
}

// ipnetOf converts a netip prefix to net.IPNet.
func ipnetOf(p netip.Prefix) net.IPNet {
	return net.IPNet{
		IP:   p.Addr().AsSlice(),
		Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen()),
	}
}
