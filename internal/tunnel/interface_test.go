package tunnel

import (
	"errors"
	"net"
	"testing"
)

// mockDriver is a minimal TunnelDriver implementation used to verify the
// interface contract without touching real kernel netlink devices.
type mockDriver struct {
	createErr error
	peerErr   error
	peer      Peer
}

func (m *mockDriver) CreateDevice(name string) error { return m.createErr }

func (m *mockDriver) AssignAddress(name string, prefix net.IPNet) error { return nil }

func (m *mockDriver) ConfigurePeer(name string, peer Peer) error {
	m.peer = peer
	return m.peerErr
}

func (m *mockDriver) RemovePeer(name string, publicKey string) error { return nil }

func (m *mockDriver) DeviceStatus(name string) (Status, error) {
	return Status{Name: name}, nil
}

func (m *mockDriver) PublicKey() string { return "mock-pubkey" }

func (m *mockDriver) DeleteDevice(name string) error { return nil }

func (m *mockDriver) Close(name string) error { return nil }

var _ TunnelDriver = (*mockDriver)(nil)

func TestMockDriverSatisfiesInterface(t *testing.T) {
	var d TunnelDriver = &mockDriver{}
	if d == nil {
		t.Fatal("nil TunnelDriver")
	}
}

func TestMockDriverCreateDevicePropagatesError(t *testing.T) {
	want := errors.New("boom")
	d := &mockDriver{createErr: want}
	if err := d.CreateDevice("wg0"); !errors.Is(err, want) {
		t.Fatalf("CreateDevice error = %v, want %v", err, want)
	}
}

func TestMockDriverConfigurePeerRecordsPeer(t *testing.T) {
	d := &mockDriver{}
	_, ipnet, err := net.ParseCIDR("10.0.0.2/32")
	if err != nil {
		t.Fatal(err)
	}
	peer := Peer{PublicKey: "pub", Endpoint: "203.0.113.10:51820", AllowedIP: *ipnet}
	if err := d.ConfigurePeer("wg0", peer); err != nil {
		t.Fatalf("ConfigurePeer: %v", err)
	}
	if d.peer.PublicKey != peer.PublicKey {
		t.Fatalf("recorded peer key = %q, want %q", d.peer.PublicKey, peer.PublicKey)
	}
	if d.peer.Endpoint != peer.Endpoint {
		t.Fatalf("recorded peer endpoint = %q, want %q", d.peer.Endpoint, peer.Endpoint)
	}
}

func TestMockDriverStatusReturnsName(t *testing.T) {
	d := &mockDriver{}
	st, err := d.DeviceStatus("wg9")
	if err != nil {
		t.Fatalf("DeviceStatus: %v", err)
	}
	if st.Name != "wg9" {
		t.Fatalf("status name = %q, want wg9", st.Name)
	}
}
