package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"mplink/internal/node"
	"mplink/internal/pairing"
	"mplink/internal/store"
	"mplink/internal/tunnel"
)

func TestNATPairingAnswerToken(t *testing.T) {
	srvA, srvB := newLinkedServers(t)

	// Public node A issues a link token; NATed node B applies with nat=true
	// and no endpoint, receiving an endpoint-less answer token.
	rec := doRequest(t, srvA, http.MethodPost, "/api/pair/generate",
		`{"name":"node-a","endpoint":"203.0.113.1:39100","proto":"wg"}`)
	gen := decodeBody[generateResponse](t, rec)
	rec = doRequest(t, srvB, http.MethodPost, "/api/pair/apply",
		fmt.Sprintf(`{"token":%q,"name":"node-b","nat":true}`, gen.Token))
	if rec.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	resp := decodeBody[applyResponse](t, rec)
	if resp.AnswerToken == "" {
		t.Fatalf("apply response = %+v", resp)
	}
	ansTok, err := pairing.Decode(resp.AnswerToken)
	if err != nil || ansTok.Endpoint != "" {
		t.Fatalf("answer token = %+v, err %v", ansTok, err)
	}

	// A applies the NAT answer token: peer kept without an endpoint.
	rec = doRequest(t, srvA, http.MethodPost, "/api/pair/apply",
		fmt.Sprintf(`{"token":%q}`, resp.AnswerToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("A apply NAT answer: %d %s", rec.Code, rec.Body)
	}
	dev, ok := srvA.links.GetByLink(gen.Link)
	if !ok || dev.PeerEndpoint != "" || dev.PeerPubKey == "" {
		t.Fatalf("A device after NAT answer = %+v", dev.DeviceRecord)
	}
}

type diagDriver struct{ mockDriver }

func TestDiagnosticsDetectsBlockedUDPAndPortDrift(t *testing.T) {
	// classifyLink unit checks.
	issues := classifyLink("203.0.113.7:39202", -1, 0, 55385, false, "")
	if len(issues) == 0 || !strings.Contains(issues[0], "sent 55385 bytes") || !strings.Contains(issues[0], "received 0") {
		t.Fatalf("blocked UDP diagnosis = %v", issues)
	}
	issues = classifyLink("203.0.113.1:39101", 10, 500, 600, false, "mesh: ping: HTTP 401")
	if len(issues) != 1 || !strings.Contains(issues[0], "MPLINK_ADMIN_TOKEN") {
		t.Fatalf("token mismatch diagnosis = %v", issues)
	}
	if got := classifyLink("203.0.113.1:39101", 15, 500, 600, true, ""); len(got) != 0 {
		t.Fatalf("healthy link reported issues: %v", got)
	}
}

func TestDiagnosticsEndpoint(t *testing.T) {
	d := &mockDriver{}
	srv := newTestServer(d)
	m := testLinkManager(t)
	srv.SetLinks(m)
	if _, err := m.CreateLink(pairing.ProtoWG, "link-diag", nil, 0); err != nil {
		t.Fatal(err)
	}
	// Override revive with a driver reporting rx=0 / tx>0 and a port drift.
	m.SetReviveForTest(func(rec store.DeviceRecord) (*node.Device, error) {
		drv := &diagDriver{mockDriver: mockDriver{pubkey: rec.PublicKey}}
		drv.status = tunnel.Status{
			Name:       rec.Name,
			Up:         true,
			ListenPort: rec.ListenPort + 100,
			Peers:      []tunnel.Peer{{PublicKey: "peer", TransmitBytes: 1200}},
		}
		return &node.Device{DeviceRecord: rec, Driver: drv}, nil
	})
	if err := m.Reload(); err != nil {
		t.Fatal(err)
	}
	rec := doRequest(t, srv, http.MethodGet, "/api/diagnostics", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("diagnostics: %d %s", rec.Code, rec.Body)
	}
	resp := decodeBody[diagnosticsResponse](t, rec)
	if len(resp.Devices) != 1 || len(resp.Devices[0].Issues) != 2 {
		t.Fatalf("diagnostics = %+v", resp)
	}
}
