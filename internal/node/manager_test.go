package node

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"mplink/internal/pairing"
	"mplink/internal/store"
	"mplink/internal/tunnel"
)

// stubRevive builds a device without touching netlink.
func stubRevive(rec store.DeviceRecord) (*Device, error) {
	return &Device{DeviceRecord: rec, Driver: &stubDriver{pub: rec.PublicKey}}, nil
}

type stubDriver struct{ pub string }

func (s *stubDriver) CreateDevice(name string) error               { return nil }
func (s *stubDriver) AssignAddress(name string, p net.IPNet) error { return nil }
func (s *stubDriver) ConfigurePeer(name string, peer tunnel.Peer) error {
	return nil
}
func (s *stubDriver) RemovePeer(name, peerPub string) error { return nil }
func (s *stubDriver) DeviceStatus(name string) (tunnel.Status, error) {
	return tunnel.Status{Name: name, Up: true}, nil
}
func (s *stubDriver) PublicKey() string              { return s.pub }
func (s *stubDriver) DeleteDevice(name string) error { return nil }
func (s *stubDriver) Close(name string) error        { return nil }

func newTestManager(t *testing.T) *Manager {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	m := NewManager(db, netip.MustParsePrefix("10.200.0.0/24"), 51820, "test-node")
	m.revive = stubRevive
	return m
}

type flakyEndpointDriver struct {
	stubDriver
	calls []string
}

func (f *flakyEndpointDriver) ConfigurePeer(name string, p tunnel.Peer) error {
	f.calls = append(f.calls, p.Endpoint)
	if p.Endpoint != "" {
		return fmt.Errorf("%w %q: no such host", tunnel.ErrResolveEndpoint, p.Endpoint)
	}
	return nil
}

// TestUnresolvablePeerEndpointFallsBackToDialIn covers pairing a NATed node
// (Docker-internal endpoint) with a public VPS: Apply must not fail when the
// remote endpoint does not resolve; the peer is kept without an endpoint.
func TestUnresolvablePeerEndpointFallsBackToDialIn(t *testing.T) {
	m := newTestManager(t)
	m.revive = func(rec store.DeviceRecord) (*Device, error) {
		return &Device{DeviceRecord: rec, Driver: &flakyEndpointDriver{stubDriver: stubDriver{pub: rec.PublicKey}}}, nil
	}
	if _, err := m.CreateLink(pairing.ProtoWG, "link-nat", nil, 0); err != nil {
		t.Fatal(err)
	}
	tok := pairing.Token{
		Version: pairing.Version, Name: "nat-node", Link: "link-nat",
		PubKey:   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		Endpoint: "mplink-stage-nat:51820", Address: "10.200.99.1/32",
		Proto: pairing.ProtoWG, IssuedAt: 1,
	}
	dev, err := m.ApplyToken(tok, 0)
	if err != nil {
		t.Fatalf("ApplyToken with unresolvable endpoint: %v", err)
	}
	if dev.PeerEndpoint != "" || dev.PeerPubKey != tok.PubKey {
		t.Fatalf("device = %+v, want peer kept without endpoint", dev.DeviceRecord)
	}
	if !strings.Contains(dev.Warning, "waiting for the remote node") {
		t.Fatalf("warning = %q", dev.Warning)
	}
	if _, ok, err := m.db.DeviceByLink("link-nat"); err != nil || !ok {
		t.Fatalf("device not persisted: ok=%v err=%v", ok, err)
	}
	if rec, _, _ := m.db.DeviceByLink("link-nat"); rec.PeerEndpoint != "" {
		t.Fatalf("persisted endpoint = %q, want empty", rec.PeerEndpoint)
	}

	// Non-resolution errors must still fail.
	err = configureLinkPeer(&errorDriver{err: errors.New("netlink down")}, dev.DeviceRecord)
	if err == nil {
		t.Fatal("expected non-DNS error to propagate")
	}
}

type errorDriver struct {
	stubDriver
	err error
}

func (e *errorDriver) ConfigurePeer(string, tunnel.Peer) error { return e.err }

func TestCreateLinkAllocatesSubnetsNamesPorts(t *testing.T) {
	m := newTestManager(t)

	d1, err := m.CreateLink(pairing.ProtoWG, "link-a", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := m.CreateLink(pairing.ProtoAWG, "link-b", &pairing.AWGParams{}, 0)
	if err != nil {
		t.Fatal(err)
	}

	if d1.Name != "mpl1" || d2.Name != "mpl2" {
		t.Fatalf("names = %s, %s; want mpl1, mpl2", d1.Name, d2.Name)
	}
	if d1.ListenPort != 51821 || d2.ListenPort != 51822 {
		t.Fatalf("ports = %d, %d; want 51821, 51822", d1.ListenPort, d2.ListenPort)
	}
	if d1.Address != "10.200.0.1/32" || d2.Address != "10.200.0.2/32" {
		t.Fatalf("addresses = %s, %s; want sequential /32s", d1.Address, d2.Address)
	}
	if d1.PublicKey == "" || d1.PrivateKey == "" {
		t.Fatal("device keys not generated")
	}
	if d2.AWG == "" {
		t.Fatal("awg params not persisted on the awg link")
	}
}

func TestApplyTokenCreatesPeerDevice(t *testing.T) {
	m := newTestManager(t)
	tok := pairing.Token{
		Version:  pairing.Version,
		Name:     "peer-node",
		NID:      "peernodeid",
		Link:     "link-x",
		PubKey:   "peerdevicepub",
		Endpoint: "192.0.2.1:51821",
		Address:  "10.200.0.1/32",
		Proto:    pairing.ProtoWG,
	}

	dev, err := m.ApplyToken(tok, 0)
	if err != nil {
		t.Fatal(err)
	}
	if dev.Address != "10.200.0.2/32" {
		t.Fatalf("applying side address = %s, want its own pool /32", dev.Address)
	}
	if dev.PeerPubKey != "peerdevicepub" || dev.PeerAddr != "10.200.0.1/32" {
		t.Fatalf("peer = %s %s, want the token device key and address", dev.PeerPubKey, dev.PeerAddr)
	}
	if dev.PeerNodeID != "peernodeid" || dev.PeerName != "peer-node" {
		t.Fatalf("peer identity = %s %s", dev.PeerNodeID, dev.PeerName)
	}

	// Applying the answer token on the issuer side reuses the same device.
	tok2 := tok
	tok2.PubKey = "answerpub"
	tok2.Address = "10.200.0.2/32"
	dev2, err := m.ApplyToken(tok2, 0)
	if err != nil {
		t.Fatal(err)
	}
	if dev2.Name != dev.Name {
		t.Fatalf("answer created a new device %s, want reuse of %s", dev2.Name, dev.Name)
	}
	if dev2.PeerPubKey != "answerpub" || dev2.PeerAddr != "10.200.0.2/32" {
		t.Fatalf("peer after answer = %s %s", dev2.PeerPubKey, dev2.PeerAddr)
	}
}

func TestManagerPersistsAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.db")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(db, netip.MustParsePrefix("10.200.0.0/24"), 51820, "test-node")
	m.revive = stubRevive
	if _, err := m.CreateLink(pairing.ProtoWG, "link-a", nil, 0); err != nil {
		t.Fatal(err)
	}
	db.Close()

	db2, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	m2 := NewManager(db2, netip.MustParsePrefix("10.200.0.0/24"), 51820, "test-node")
	m2.revive = stubRevive
	if err := m2.Restore(); err != nil {
		t.Fatal(err)
	}
	dev, ok := m2.GetByLink("link-a")
	if !ok {
		t.Fatal("link device not restored")
	}
	if dev.Name != "mpl1" || dev.ListenPort != 51821 || dev.Address != "10.200.0.1/32" {
		t.Fatalf("restored device = %+v", dev.DeviceRecord)
	}
	// A new link after restore must not collide with the restored one.
	d2, err := m2.CreateLink(pairing.ProtoWG, "link-b", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if d2.Name == dev.Name || d2.Address == dev.Address || d2.ListenPort == dev.ListenPort {
		t.Fatalf("allocation collided with restored device: %+v vs %+v", d2.DeviceRecord, dev.DeviceRecord)
	}
}

func TestEnsureClientDevice(t *testing.T) {
	m := newTestManager(t)

	// No primary yet: a wg client device is dedicated from the start.
	dev, err := m.EnsureClientDevice(pairing.ProtoWG, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !dev.ClientDevice() {
		t.Fatalf("device %+v is not a client device", dev.DeviceRecord)
	}
	if dev.Address != "" {
		t.Fatalf("client device address = %q, want none (clients use the client subnet)", dev.Address)
	}

	// Idempotent: the same device comes back.
	again, err := m.EnsureClientDevice(pairing.ProtoWG, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if again.Name != dev.Name {
		t.Fatalf("second call returned %s, want the same %s", again.Name, dev.Name)
	}

	// The primary device wins for its own protocol.
	primary, err := m.EnsurePrimary("wg0", pairing.ProtoWG, 51820, "10.0.0.1/24", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.EnsureClientDevice(pairing.ProtoWG, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != primary.Name {
		t.Fatalf("wg clients on %s, want the primary %s", got.Name, primary.Name)
	}
	if primary.ClientDevice() {
		t.Fatal("primary device reported as client device")
	}

	// A different protocol gets its own dedicated device with AWG params.
	awg := &pairing.AWGParams{Jc: 5}
	awgDev, err := m.EnsureClientDevice(pairing.ProtoAWG, awg, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !awgDev.ClientDevice() || awgDev.Proto != pairing.ProtoAWG {
		t.Fatalf("awg client device = %+v", awgDev.DeviceRecord)
	}
	if awgDev.Name == dev.Name || awgDev.Name == primary.Name {
		t.Fatalf("awg client device name collides: %s", awgDev.Name)
	}
	if p := awgDev.AWGParams(); p == nil || p.Jc != 5 {
		t.Fatalf("awg params = %+v, want persisted Jc=5", p)
	}

	// Client devices persist across a restart like any other device.
	db2, err := store.Open(filepath.Join(t.TempDir(), "state2.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db2.Close() })
	recs, err := m.db.Devices()
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range recs {
		if err := db2.PutDevice(rec); err != nil {
			t.Fatal(err)
		}
	}
	m2 := NewManager(db2, netip.MustParsePrefix("10.200.0.0/24"), 51820, "test-node")
	m2.revive = stubRevive
	if err := m2.Restore(); err != nil {
		t.Fatal(err)
	}
	restored, err := m2.EnsureClientDevice(pairing.ProtoAWG, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Name != awgDev.Name {
		t.Fatalf("restored awg client device = %s, want %s", restored.Name, awgDev.Name)
	}
}

func TestCustomListenPorts(t *testing.T) {
	m := newTestManager(t)

	// A link device on a requested port.
	d1, err := m.CreateLink(pairing.ProtoWG, "link-a", nil, 51900)
	if err != nil {
		t.Fatal(err)
	}
	if d1.ListenPort != 51900 {
		t.Fatalf("port = %d, want 51900", d1.ListenPort)
	}

	// The port is now taken.
	if _, err := m.CreateLink(pairing.ProtoWG, "link-b", nil, 51900); err == nil {
		t.Fatal("want error for a duplicate port")
	}
	// Out-of-range ports are rejected.
	if _, err := m.CreateLink(pairing.ProtoWG, "link-c", nil, 70000); err == nil {
		t.Fatal("want error for port 70000")
	}
	if _, err := m.CreateLink(pairing.ProtoWG, "link-d", nil, -1); err == nil {
		t.Fatal("want error for port -1")
	}

	// Auto allocation skips the custom port too.
	d2, err := m.CreateLink(pairing.ProtoWG, "link-e", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if d2.ListenPort == 51900 {
		t.Fatal("auto allocation handed out the taken port")
	}

	// A client device honors the requested port once; afterwards the
	// existing device is returned and a mismatched request is an error.
	c1, err := m.EnsureClientDevice(pairing.ProtoAWG, &pairing.AWGParams{}, 51910)
	if err != nil {
		t.Fatal(err)
	}
	if c1.ListenPort != 51910 {
		t.Fatalf("client device port = %d, want 51910", c1.ListenPort)
	}
	c2, err := m.EnsureClientDevice(pairing.ProtoAWG, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if c2.Name != c1.Name {
		t.Fatalf("second call returned %s, want %s", c2.Name, c1.Name)
	}
	if _, err := m.EnsureClientDevice(pairing.ProtoAWG, nil, 51911); err == nil {
		t.Fatal("want error for a mismatched port on an existing device")
	}

	// ApplyToken with a port for the new device; re-applying on the same
	// link with a different port is an error.
	tok := pairing.Token{
		Version: pairing.Version, Proto: pairing.ProtoWG, Link: "link-x",
		PubKey: "k", Address: "10.200.0.1/32",
	}
	dev, err := m.ApplyToken(tok, 51920)
	if err != nil {
		t.Fatal(err)
	}
	if dev.ListenPort != 51920 {
		t.Fatalf("applied device port = %d, want 51920", dev.ListenPort)
	}
	if _, err := m.ApplyToken(tok, 51921); err == nil {
		t.Fatal("want error for a mismatched port on the existing link device")
	}
	if _, err := m.ApplyToken(tok, 51920); err != nil {
		t.Fatalf("re-apply with the matching port: %v", err)
	}
}
