package node

import (
	"errors"
	"strings"
	"testing"

	"mplink/internal/pairing"
	"mplink/internal/store"
	"mplink/internal/tunnel"
)

type recDriver struct {
	stubDriver
	deleted []string
	peers   []tunnel.Peer
}

func (r *recDriver) DeleteDevice(name string) error {
	r.deleted = append(r.deleted, name)
	return nil
}

func (r *recDriver) ConfigurePeer(name string, p tunnel.Peer) error {
	r.peers = append(r.peers, p)
	return nil
}

func newRecordingManager(t *testing.T) (*Manager, map[string]*recDriver) {
	t.Helper()
	m := newTestManager(t)
	drivers := make(map[string]*recDriver)
	m.revive = func(rec store.DeviceRecord) (*Device, error) {
		d := &recDriver{stubDriver: stubDriver{pub: rec.PublicKey}}
		drivers[rec.PublicKey] = d
		return &Device{DeviceRecord: rec, Driver: d}, nil
	}
	return m, drivers
}

func pairTestLink(t *testing.T, m *Manager, linkID string, port int) *Device {
	t.Helper()
	if _, err := m.CreateLink(pairing.ProtoWG, linkID, nil, port); err != nil {
		t.Fatal(err)
	}
	dev, err := m.ApplyToken(pairing.Token{
		Version: pairing.Version, Link: linkID, Name: "peer", NID: "peer-nid",
		PubKey:   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		Endpoint: "192.0.2.10:51820", Address: "10.200.9.1/32", Proto: pairing.ProtoWG,
	}, port)
	if err != nil {
		t.Fatal(err)
	}
	return dev
}

func TestDeleteLink(t *testing.T) {
	m, drivers := newRecordingManager(t)
	dev := pairTestLink(t, m, "link-del", 51900)
	drv := drivers[dev.PublicKey]

	if err := m.DeleteLink("link-del"); err != nil {
		t.Fatal(err)
	}
	if len(drv.deleted) != 1 || drv.deleted[0] != dev.Name {
		t.Fatalf("DeleteDevice calls = %v, want %s", drv.deleted, dev.Name)
	}
	if _, ok := m.GetByLink("link-del"); ok {
		t.Fatal("deleted link still in manager")
	}
	if _, ok, err := m.db.DeviceByLink("link-del"); err != nil || ok {
		t.Fatalf("deleted link still persisted: ok=%v err=%v", ok, err)
	}
	if err := m.DeleteLink("link-del"); !errors.Is(err, ErrLinkNotFound) {
		t.Fatalf("second delete = %v, want ErrLinkNotFound", err)
	}
	if err := m.DeleteLink(""); !errors.Is(err, ErrLinkNotFound) {
		t.Fatalf("empty link id = %v, want ErrLinkNotFound", err)
	}
}

func TestUpdatePeerEndpoint(t *testing.T) {
	m, drivers := newRecordingManager(t)
	dev := pairTestLink(t, m, "link-ep", 51900)
	drv := drivers[dev.PublicKey]

	updated, err := m.UpdatePeerEndpoint("link-ep", "203.0.113.7:51820")
	if err != nil {
		t.Fatal(err)
	}
	if updated.PeerEndpoint != "203.0.113.7:51820" || updated.Warning != "" {
		t.Fatalf("updated device = %+v", updated.DeviceRecord)
	}
	last := drv.peers[len(drv.peers)-1]
	if last.Endpoint != "203.0.113.7:51820" {
		t.Fatalf("driver peer endpoint = %q", last.Endpoint)
	}
	if rec, ok, err := m.db.DeviceByLink("link-ep"); err != nil || !ok || rec.PeerEndpoint != "203.0.113.7:51820" {
		t.Fatalf("persisted endpoint = %q ok=%v err=%v", rec.PeerEndpoint, ok, err)
	}

	// Clearing the endpoint keeps the peer without an endpoint (dial-in mode).
	cleared, err := m.UpdatePeerEndpoint("link-ep", "")
	if err != nil || cleared.PeerEndpoint != "" {
		t.Fatalf("clear endpoint: dev=%+v err=%v", cleared.DeviceRecord, err)
	}

	// Pending links and unknown IDs are rejected.
	if _, err := m.CreateLink(pairing.ProtoWG, "link-pending", nil, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpdatePeerEndpoint("link-pending", "203.0.113.7:51820"); err == nil {
		t.Fatal("want error for unpaired link")
	}
	if _, err := m.UpdatePeerEndpoint("missing", "203.0.113.7:51820"); !errors.Is(err, ErrLinkNotFound) {
		t.Fatalf("unknown link = %v, want ErrLinkNotFound", err)
	}
}

func TestReconfigureLink(t *testing.T) {
	m, drivers := newRecordingManager(t)
	dev := pairTestLink(t, m, "link-rec", 51900)
	drv := drivers[dev.PublicKey]
	pairTestLink(t, m, "link-other", 51901)

	// wg -> awg keeping the port.
	awg := &pairing.AWGParams{Jc: 4}
	switched, err := m.ReconfigureLink("link-rec", pairing.ProtoAWG, 0, awg)
	if err != nil {
		t.Fatal(err)
	}
	if switched.Name != dev.Name || switched.PublicKey != dev.PublicKey || switched.PrivateKey != dev.PrivateKey {
		t.Fatalf("identity changed on proto switch: %+v vs %+v", switched.DeviceRecord, dev.DeviceRecord)
	}
	if switched.Proto != pairing.ProtoAWG || switched.ListenPort != 51900 || switched.AWGParams() == nil {
		t.Fatalf("switched record = %+v", switched.DeviceRecord)
	}
	if len(drv.deleted) != 1 {
		t.Fatalf("old driver DeleteDevice calls = %v", drv.deleted)
	}

	// Same proto and port with new AWG params still recreates the device.
	reTuned, err := m.ReconfigureLink("link-rec", pairing.ProtoAWG, 0, &pairing.AWGParams{Jc: 0})
	if err != nil || reTuned.AWGParams() == nil || reTuned.AWGParams().Jc != 0 {
		t.Fatalf("awg param update on same proto/port = %+v, err %v", reTuned.DeviceRecord, err)
	}
	if rec, ok, err := m.db.DeviceByLink("link-rec"); err != nil || !ok || !strings.Contains(rec.AWG, `"jc":0`) {
		t.Fatalf("persisted AWG = %q ok=%v err=%v", rec.AWG, ok, err)
	}

	// Port conflict is rejected without touching the device.
	if _, err := m.ReconfigureLink("link-rec", pairing.ProtoWG, 51901, nil); !errors.Is(err, ErrPort) {
		t.Fatalf("conflicting port = %v, want ErrPort", err)
	}

	// awg -> wg on a new port clears AWG params.
	back, err := m.ReconfigureLink("link-rec", pairing.ProtoWG, 51902, nil)
	if err != nil {
		t.Fatal(err)
	}
	if back.Proto != pairing.ProtoWG || back.ListenPort != 51902 || back.AWG != "" {
		t.Fatalf("back to wg = %+v", back.DeviceRecord)
	}

	// No-op re-issue does not recreate the interface.
	before := len(drivers[dev.PublicKey].deleted)
	noop, err := m.ReconfigureLink("link-rec", pairing.ProtoWG, 0, nil)
	if err != nil || noop != back {
		t.Fatalf("noop reconfigure = %+v err=%v", noop.DeviceRecord, err)
	}
	if len(drivers[dev.PublicKey].deleted) != before {
		t.Fatal("noop reconfigure recreated the device")
	}

	// Revival failure rolls back to the previous live configuration.
	m.revive = func(rec store.DeviceRecord) (*Device, error) {
		if rec.Proto == pairing.ProtoAWG {
			return nil, errors.New("amneziawg module missing")
		}
		d := &recDriver{stubDriver: stubDriver{pub: rec.PublicKey}}
		drivers[rec.PublicKey] = d
		return &Device{DeviceRecord: rec, Driver: d}, nil
	}
	if _, err := m.ReconfigureLink("link-rec", pairing.ProtoAWG, 0, awg); err == nil {
		t.Fatal("want revival error")
	}
	cur, ok := m.GetByLink("link-rec")
	if !ok || cur.Proto != pairing.ProtoWG || cur.ListenPort != 51902 {
		t.Fatalf("rollback state = %+v ok=%v", cur.DeviceRecord, ok)
	}
}

func TestApplyTokenSwitchesExistingLinkProto(t *testing.T) {
	m := newTestManager(t)
	var peers []string
	m.revive = func(rec store.DeviceRecord) (*Device, error) {
		return &Device{DeviceRecord: rec, Driver: &endpointCaptureDriver{stubDriver: stubDriver{pub: rec.PublicKey}, peers: &peers}}, nil
	}
	dev := pairTestLink(t, m, "link-switch", 51900)

	// Remote side switched to awg and re-issued the token for the same link.
	dev2, err := m.ApplyToken(pairing.Token{
		Version: pairing.Version, Link: "link-switch",
		PubKey:   "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		Endpoint: "192.0.2.10:52901", Address: "10.200.9.1/32", Proto: pairing.ProtoAWG,
		AWG: &pairing.AWGParams{Jc: 6},
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if dev2.Name != dev.Name || dev2.Proto != pairing.ProtoAWG || dev2.PeerPubKey != "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" {
		t.Fatalf("after awg answer apply: %+v", dev2.DeviceRecord)
	}
	if len(peers) == 0 || !strings.Contains(peers[len(peers)-1], "192.0.2.10:52901") {
		t.Fatalf("captured peers = %v", peers)
	}
}

type endpointCaptureDriver struct {
	stubDriver
	peers *[]string
}

func (e *endpointCaptureDriver) ConfigurePeer(_ string, p tunnel.Peer) error {
	*e.peers = append(*e.peers, p.Endpoint)
	return nil
}
