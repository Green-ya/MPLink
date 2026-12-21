package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"mplink/internal/clients"
	"mplink/internal/mesh"
	"mplink/internal/node"
	"mplink/internal/pairing"
	"mplink/internal/store"
	"mplink/internal/tunnel"
)

var testPubKey = base64.StdEncoding.EncodeToString(make([]byte, 32))

// mockDriver is a TunnelDriver stub capturing ConfigurePeer calls.
type mockDriver struct {
	pubkey       string
	peer         tunnel.Peer
	peerErr      error
	removed      []string
	removeErr    error
	status       tunnel.Status
	statusErr    error
	awgParams    tunnel.AWGParams
	awgParamsErr error
}

func (m *mockDriver) CreateDevice(name string) error { return nil }

func (m *mockDriver) AssignAddress(name string, prefix net.IPNet) error { return nil }

func (m *mockDriver) ConfigurePeer(name string, peer tunnel.Peer) error {
	m.peer = peer
	return m.peerErr
}

func (m *mockDriver) RemovePeer(name string, publicKey string) error {
	m.removed = append(m.removed, publicKey)
	return m.removeErr
}

func (m *mockDriver) DeviceStatus(name string) (tunnel.Status, error) {
	if m.statusErr != nil {
		return tunnel.Status{}, m.statusErr
	}
	return m.status, nil
}

func (m *mockDriver) PublicKey() string { return m.pubkey }

func (m *mockDriver) SetAWGParams(name string, p tunnel.AWGParams) error {
	m.awgParams = p
	return m.awgParamsErr
}

func (m *mockDriver) DeleteDevice(name string) error { return nil }

func (m *mockDriver) Close(name string) error { return nil }

func newTestServer(d *mockDriver) *Server {
	d.pubkey = testPubKey
	return NewServer(d, "wg0", NodeInfo{Name: "test-node", Proto: pairing.ProtoWG})
}

func doRequest(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func decodeBody[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
	return v
}

func validGenerateBody() string {
	return `{"name":"node-b","endpoint":"203.0.113.20:51820","address":"10.0.0.3/32","proto":"wg"}`
}

func TestPairGenerateOK(t *testing.T) {
	d := &mockDriver{}
	rec := doRequest(t, newTestServer(d), http.MethodPost, "/api/pair/generate", validGenerateBody())
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	resp := decodeBody[generateResponse](t, rec)
	tok, err := pairing.Decode(resp.Token)
	if err != nil {
		t.Fatalf("issued token does not decode: %v", err)
	}
	if tok.PubKey != testPubKey {
		t.Fatalf("token pubkey = %q, want node key %q", tok.PubKey, testPubKey)
	}
	if tok.Name != "node-b" || tok.Endpoint != "203.0.113.20:51820" ||
		tok.Address != "10.0.0.3/32" || tok.Proto != pairing.ProtoWG {
		t.Fatalf("unexpected token fields: %+v", tok)
	}
	if dt := time.Since(time.Unix(tok.IssuedAt, 0)); dt < 0 || dt > time.Minute {
		t.Fatalf("token ts %d is not recent (%s)", tok.IssuedAt, dt)
	}
}

func TestPairGenerateErrors(t *testing.T) {
	cases := map[string]string{
		"proto mismatch":   `{"name":"n","endpoint":"1.2.3.4:51820","address":"10.0.0.3/32","proto":"awg"}`,
		"invalid address":  `{"name":"n","endpoint":"1.2.3.4:51820","address":"banana","proto":"wg"}`,
		"invalid endpoint": `{"name":"n","endpoint":"1.2.3.4","address":"10.0.0.3/32","proto":"wg"}`,
		"empty name":       `{"name":"","endpoint":"1.2.3.4:51820","address":"10.0.0.3/32","proto":"wg"}`,
		"malformed json":   `{"name":`,
		"empty body":       ``,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			d := &mockDriver{}
			rec := doRequest(t, newTestServer(d), http.MethodPost, "/api/pair/generate", body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestPairApplyOK(t *testing.T) {
	token, err := pairing.Encode(pairing.Token{
		Version: pairing.Version, Name: "node-b", PubKey: testPubKey,
		Endpoint: "203.0.113.20:51820", Address: "10.0.0.3/32",
		Proto: pairing.ProtoWG, IssuedAt: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	d := &mockDriver{}
	rec := doRequest(t, newTestServer(d), http.MethodPost, "/api/pair/apply",
		`{"token":"`+token+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	if d.peer.PublicKey != testPubKey {
		t.Fatalf("configured pubkey = %q, want %q", d.peer.PublicKey, testPubKey)
	}
	if d.peer.Endpoint != "203.0.113.20:51820" {
		t.Fatalf("configured endpoint = %q", d.peer.Endpoint)
	}
	if d.peer.AllowedIP.String() != "10.0.0.3/32" {
		t.Fatalf("configured allowed ip = %q", d.peer.AllowedIP.String())
	}
	resp := decodeBody[applyResponse](t, rec)
	if resp.Peer.PublicKey != testPubKey || resp.Peer.AllowedIP != "10.0.0.3/32" {
		t.Fatalf("unexpected response peer: %+v", resp.Peer)
	}
}

func TestPairApplyErrors(t *testing.T) {
	awgToken, err := pairing.Encode(pairing.Token{
		Version: pairing.Version, Name: "n", PubKey: testPubKey,
		Endpoint: "1.2.3.4:51820", Address: "10.0.0.3/32",
		Proto: pairing.ProtoAWG,
		AWG: &pairing.AWGParams{
			Jc: 3, Jmin: 40, Jmax: 70, S1: 15, S2: 20,
			H1: "1", H2: "2", H3: "3", H4: "4",
		},
		IssuedAt: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		body     string
		wantCode int
	}{
		"garbage token":  {`{"token":"MESH1-@@@"}`, http.StatusBadRequest},
		"empty token":    {`{"token":""}`, http.StatusBadRequest},
		"proto mismatch": {`{"token":"` + awgToken + `"}`, http.StatusBadRequest},
		"malformed json": {`{"token":`, http.StatusBadRequest},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			d := &mockDriver{}
			rec := doRequest(t, newTestServer(d), http.MethodPost, "/api/pair/apply", tc.body)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, tc.wantCode, rec.Body)
			}
		})
	}
}

func TestPairApplyDriverError(t *testing.T) {
	token, err := pairing.Encode(pairing.Token{
		Version: pairing.Version, Name: "n", PubKey: testPubKey,
		Endpoint: "1.2.3.4:51820", Address: "10.0.0.3/32",
		Proto: pairing.ProtoWG, IssuedAt: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	d := &mockDriver{peerErr: errTest}
	rec := doRequest(t, newTestServer(d), http.MethodPost, "/api/pair/apply",
		`{"token":"`+token+`"}`)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body %s", rec.Code, rec.Body)
	}
}

var errTest = errTestSentinel{}

type errTestSentinel struct{}

func (errTestSentinel) Error() string { return "test driver error" }

// TestPairApplyAdoptsAWGParams ensures that applying an AmneziaWG token
// reconfigures the device with the token's obfuscation parameters.
func TestPairApplyAdoptsAWGParams(t *testing.T) {
	params := &pairing.AWGParams{
		Jc: 5, Jmin: 60, Jmax: 90, S1: 25, S2: 30,
		H1: "10", H2: "20", H3: "30", H4: "40",
	}
	token, err := pairing.Encode(pairing.Token{
		Version: pairing.Version, Name: "n", PubKey: testPubKey,
		Endpoint: "1.2.3.4:51820", Address: "10.0.0.3/32",
		Proto: pairing.ProtoAWG, AWG: params, IssuedAt: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	d := &mockDriver{pubkey: testPubKey}
	s := NewServer(d, "awg0", NodeInfo{Name: "awg-node", Proto: pairing.ProtoAWG, AWG: nil})
	rec := doRequest(t, s, http.MethodPost, "/api/pair/apply", `{"token":"`+token+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	if d.awgParams != tunnel.AWGParams(*params) {
		t.Fatalf("device params = %+v, want %+v", d.awgParams, params)
	}
}

func TestPeersOK(t *testing.T) {
	_, ipnet, err := net.ParseCIDR("10.0.0.3/32")
	if err != nil {
		t.Fatal(err)
	}
	d := &mockDriver{status: tunnel.Status{
		Name: "wg0",
		Up:   true,
		Peers: []tunnel.Peer{
			{PublicKey: testPubKey, Endpoint: "203.0.113.20:51820", AllowedIP: *ipnet},
		},
	}}
	rec := doRequest(t, newTestServer(d), http.MethodGet, "/api/peers", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	resp := decodeBody[peersResponse](t, rec)
	if len(resp.Peers) != 1 {
		t.Fatalf("got %d peers, want 1", len(resp.Peers))
	}
	p := resp.Peers[0]
	if p.PublicKey != testPubKey || p.Endpoint != "203.0.113.20:51820" || p.AllowedIP != "10.0.0.3/32" {
		t.Fatalf("unexpected peer: %+v", p)
	}
}

func TestPeersEmpty(t *testing.T) {
	d := &mockDriver{status: tunnel.Status{Name: "wg0"}}
	rec := doRequest(t, newTestServer(d), http.MethodGet, "/api/peers", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	resp := decodeBody[peersResponse](t, rec)
	if resp.Peers == nil || len(resp.Peers) != 0 {
		t.Fatalf("peers = %+v, want empty non-null list", resp.Peers)
	}
}

func TestPeersDriverError(t *testing.T) {
	d := &mockDriver{statusErr: errTest}
	rec := doRequest(t, newTestServer(d), http.MethodGet, "/api/peers", "")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
}

func TestMethodNotAllowed(t *testing.T) {
	d := &mockDriver{}
	s := newTestServer(d)
	for path, method := range map[string]string{
		"/api/pair/generate": http.MethodGet,
		"/api/pair/apply":    http.MethodGet,
		"/api/peers":         http.MethodPost,
	} {
		rec := doRequest(t, s, method, path, "")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s: status = %d, want 405", method, path, rec.Code)
		}
	}
}

func TestUnknownRoute(t *testing.T) {
	d := &mockDriver{}
	rec := doRequest(t, newTestServer(d), http.MethodGet, "/api/nope", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestIndexServesEmbeddedUI(t *testing.T) {
	d := &mockDriver{}
	rec := doRequest(t, newTestServer(d), http.MethodGet, "/", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("Content-Type = %q, want text/html", ct)
	}
	if !strings.Contains(rec.Body.String(), "MPLink") {
		t.Fatal("index body does not contain the app marker")
	}
}

func TestNodeInfo(t *testing.T) {
	d := &mockDriver{}
	rec := doRequest(t, newTestServer(d), http.MethodGet, "/api/node", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	resp := decodeBody[nodeResponse](t, rec)
	if resp.Name != "test-node" || resp.Proto != pairing.ProtoWG || resp.PublicKey != testPubKey {
		t.Fatalf("unexpected node info: %+v", resp)
	}
	if resp.AWG != nil {
		t.Fatalf("awg must be nil for a wg node, got %+v", resp.AWG)
	}
}

// TestPairGenerateAWGAutofill ensures an AmneziaWG node offers its own
// obfuscation parameters when the request omits them.
func TestPairGenerateAWGAutofill(t *testing.T) {
	params := &pairing.AWGParams{
		Jc: 3, Jmin: 40, Jmax: 70, S1: 15, S2: 20,
		H1: "1", H2: "2", H3: "3", H4: "4",
	}
	d := &mockDriver{pubkey: testPubKey}
	s := NewServer(d, "awg0", NodeInfo{Name: "awg-node", Proto: pairing.ProtoAWG, AWG: params})
	body := `{"name":"n","endpoint":"1.2.3.4:51820","address":"10.0.0.3/32","proto":"awg"}`
	rec := doRequest(t, s, http.MethodPost, "/api/pair/generate", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	resp := decodeBody[generateResponse](t, rec)
	tok, err := pairing.Decode(resp.Token)
	if err != nil {
		t.Fatalf("issued token does not decode: %v", err)
	}
	if tok.AWG == nil || *tok.AWG != *params {
		t.Fatalf("token awg = %+v, want node params %+v", tok.AWG, params)
	}
}

// fakeMesh records Receive calls and serves canned routes.
type fakeMesh struct {
	received   []mesh.Update
	receiveErr error
	routes     []mesh.Route
	neighbors  []mesh.NeighborStatus
	origins    []netip.Prefix
}

func (f *fakeMesh) Receive(u mesh.Update) error {
	f.received = append(f.received, u)
	return f.receiveErr
}

func (f *fakeMesh) Routes() []mesh.Route { return f.routes }

func (f *fakeMesh) Neighbors() []mesh.NeighborStatus { return f.neighbors }

func (f *fakeMesh) Originated() []netip.Prefix { return f.origins }

func TestMeshUpdateOK(t *testing.T) {
	fm := &fakeMesh{}
	d := &mockDriver{}
	s := newTestServer(d)
	s.SetMesh(fm)
	body := `{"sender_id":"peer1","routes":[{"prefix":"10.2.0.0/24","source_id":"b","seqno":3,"metric":21000}]}`
	rec := doRequest(t, s, http.MethodPost, "/api/mesh/update", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	if len(fm.received) != 1 || fm.received[0].SenderID != "peer1" {
		t.Fatalf("received = %+v", fm.received)
	}
	r := fm.received[0].Routes[0]
	if r.Prefix.String() != "10.2.0.0/24" || r.Seqno != 3 || r.Metric != 21000 {
		t.Fatalf("route = %+v", r)
	}
}

func TestMeshUpdateUnknownNeighbor(t *testing.T) {
	fm := &fakeMesh{receiveErr: &mesh.UnknownNeighborError{ID: "ghost"}}
	d := &mockDriver{}
	s := newTestServer(d)
	s.SetMesh(fm)
	rec := doRequest(t, s, http.MethodPost, "/api/mesh/update", `{"sender_id":"ghost","routes":[]}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestMeshUpdateWithoutEngine(t *testing.T) {
	d := &mockDriver{}
	rec := doRequest(t, newTestServer(d), http.MethodPost, "/api/mesh/update", `{"sender_id":"x","routes":[]}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 when mesh is disabled", rec.Code)
	}
}

func TestRoutesEndpoint(t *testing.T) {
	pfx := netip.MustParsePrefix("10.2.0.0/24")
	fm := &fakeMesh{
		routes: []mesh.Route{
			{Prefix: pfx, SourceID: "b", Seqno: 4, Metric: 21000, NextHop: "r1"},
		},
		neighbors: []mesh.NeighborStatus{
			{ID: "r1", Addr: "10.0.0.2", RTTus: 900, Up: true},
		},
		origins: []netip.Prefix{pfx},
	}
	d := &mockDriver{}
	s := newTestServer(d)
	s.SetMesh(fm)
	rec := doRequest(t, s, http.MethodGet, "/api/routes", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	resp := decodeBody[routesResponse](t, rec)
	if len(resp.Routes) != 1 || resp.Routes[0].NextHop != "r1" || resp.Routes[0].Metric != 21000 {
		t.Fatalf("routes = %+v", resp.Routes)
	}
	if len(resp.Neighbors) != 1 || !resp.Neighbors[0].Up || resp.Neighbors[0].RTTus != 900 {
		t.Fatalf("neighbors = %+v", resp.Neighbors)
	}
	if len(resp.Originated) != 1 || resp.Originated[0] != pfx {
		t.Fatalf("originated = %+v", resp.Originated)
	}
}

func TestNodeInfoIncludesRole(t *testing.T) {
	d := &mockDriver{pubkey: testPubKey}
	s := NewServer(d, "wg0", NodeInfo{Name: "gw-node", Proto: pairing.ProtoWG, Role: "gateway"})
	rec := doRequest(t, s, http.MethodGet, "/api/node", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	resp := decodeBody[nodeResponse](t, rec)
	if resp.Role != "gateway" {
		t.Fatalf("role = %q, want gateway", resp.Role)
	}
}

func TestAuthDisabledByDefault(t *testing.T) {
	s := newTestServer(&mockDriver{})
	rec := doRequest(t, s, http.MethodGet, "/api/node", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("no token configured: got %d, want 200", rec.Code)
	}
}

func TestAuthRequired(t *testing.T) {
	s := newTestServer(&mockDriver{})
	s.SetAuthToken("secret-token")

	// Every /api/* endpoint rejects requests without the token.
	for _, path := range []string{"/api/node", "/api/peers", "/api/routes"} {
		rec := doRequest(t, s, http.MethodGet, path, "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s without token: got %d, want 401", path, rec.Code)
		}
	}
	rec := doRequest(t, s, http.MethodGet, "/api/node", "")
	if !strings.Contains(rec.Body.String(), "bearer") {
		t.Fatalf("401 body should explain the scheme, got %q", rec.Body.String())
	}

	// A wrong token is rejected too.
	r := httptest.NewRequest(http.MethodGet, "/api/node", nil)
	r.Header.Set("Authorization", "Bearer wrong-token")
	wrong := httptest.NewRecorder()
	s.ServeHTTP(wrong, r)
	if wrong.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: got %d, want 401", wrong.Code)
	}

	// The correct token passes, for GET and POST alike.
	r = httptest.NewRequest(http.MethodGet, "/api/node", nil)
	r.Header.Set("Authorization", "Bearer secret-token")
	ok := httptest.NewRecorder()
	s.ServeHTTP(ok, r)
	if ok.Code != http.StatusOK {
		t.Fatalf("correct token: got %d, want 200", ok.Code)
	}

	// The UI itself stays public so the browser can ask for the token.
	rec = doRequest(t, s, http.MethodGet, "/", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("UI must stay public: got %d, want 200", rec.Code)
	}
}

func TestMetricsEndpoint(t *testing.T) {
	pfx := netip.MustParsePrefix("10.2.0.0/24")
	fm := &fakeMesh{
		routes: []mesh.Route{
			{Prefix: pfx, SourceID: "b", Seqno: 4, Metric: 21000, NextHop: "r1"},
		},
		neighbors: []mesh.NeighborStatus{
			{ID: "r1", Name: "mid1", Role: "node", Addr: "10.0.0.2", RTTus: 900, Up: true},
		},
		origins: []netip.Prefix{pfx},
	}
	s := newTestServer(&mockDriver{})
	s.SetMesh(fm)

	rec := doRequest(t, s, http.MethodGet, "/metrics", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("content-type = %q", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`mplink_node_info{name="test-node",proto="wg",role="",public_key="` + testPubKey + `"} 1`,
		`mplink_mesh_link_up{neighbor="r1",name="mid1",role="node",addr="10.0.0.2"} 1`,
		`mplink_mesh_link_rtt_us{neighbor="r1",name="mid1",role="node",addr="10.0.0.2"} 900`,
		`mplink_mesh_routes 1`,
		`mplink_mesh_route_metric{prefix="10.2.0.0/24",source="b",next_hop="r1"} 21000`,
		`mplink_mesh_originated_prefixes 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics missing %q\n%s", want, body)
		}
	}
}

func TestMetricsRequiresAuth(t *testing.T) {
	s := newTestServer(&mockDriver{})
	s.SetMesh(&fakeMesh{})
	s.SetAuthToken("secret-token")
	rec := doRequest(t, s, http.MethodGet, "/metrics", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("metrics without token: got %d, want 401", rec.Code)
	}
}

func TestMetricsWithoutEngine(t *testing.T) {
	rec := doRequest(t, newTestServer(&mockDriver{}), http.MethodGet, "/metrics", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 when mesh is disabled", rec.Code)
	}
}

func newTestClientsManager(t *testing.T) *clients.Manager {
	t.Helper()
	m, err := clients.NewManager(netip.MustParsePrefix("10.10.1.0/24"), nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return m
}

var testClientView = clients.View{
	PublicKey:  testPubKey,
	Proto:      pairing.ProtoWG,
	AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")},
}

func TestClientCreateListConfigDelete(t *testing.T) {
	d := &mockDriver{}
	s := newTestServer(d)
	s.SetClients(newTestClientsManager(t), testClientView)

	// Create.
	rec := doRequest(t, s, http.MethodPost, "/api/clients",
		`{"name":"laptop","endpoint":"gw.example:51820"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: status = %d, body %s", rec.Code, rec.Body)
	}
	created := decodeBody[clients.Client](t, rec)
	if created.Address != "10.10.1.2/32" || created.PrivateKey == "" || created.PublicKey == "" {
		t.Fatalf("created = %+v", created)
	}
	// The peer landed on the device with the static /32.
	if d.peer.PublicKey != created.PublicKey || d.peer.AllowedIP.String() != "10.10.1.2/32" {
		t.Fatalf("configured peer = %+v", d.peer)
	}

	// Duplicate name rejected.
	rec = doRequest(t, s, http.MethodPost, "/api/clients",
		`{"name":"laptop","endpoint":"gw.example:51820"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("duplicate: status = %d, want 400", rec.Code)
	}

	// List hides private keys.
	rec = doRequest(t, s, http.MethodGet, "/api/clients", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list: status = %d", rec.Code)
	}
	list := decodeBody[struct {
		Clients []clients.Client `json:"clients"`
	}](t, rec)
	if len(list.Clients) != 1 || list.Clients[0].Name != "laptop" {
		t.Fatalf("list = %+v", list)
	}
	if list.Clients[0].PrivateKey != "" {
		t.Fatalf("list leaks private key: %+v", list.Clients[0])
	}

	// Config renders in both formats.
	rec = doRequest(t, s, http.MethodGet, "/api/clients/laptop/config", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("config: status = %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "[Interface]") || !strings.Contains(body, "PrivateKey = ") ||
		!strings.Contains(body, "AllowedIPs = 10.10.0.0/24") ||
		!strings.Contains(body, "Endpoint = gw.example:51820") {
		t.Fatalf("wg config:\n%s", body)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "mplink-laptop-wg.conf") {
		t.Fatalf("content-disposition = %q", cd)
	}
	rec = doRequest(t, s, http.MethodGet, "/api/clients/laptop/config?format=mikrotik", "")
	if !strings.Contains(rec.Body.String(), "/interface wireguard add name=mplink") {
		t.Fatalf("mikrotik config:\n%s", rec.Body.String())
	}
	rec = doRequest(t, s, http.MethodGet, "/api/clients/laptop/config?format=openvpn", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad format: status = %d, want 400", rec.Code)
	}

	// Delete removes the peer and the record.
	rec = doRequest(t, s, http.MethodDelete, "/api/clients/laptop", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: status = %d, body %s", rec.Code, rec.Body)
	}
	if len(d.removed) != 1 || d.removed[0] != created.PublicKey {
		t.Fatalf("removed peers = %v", d.removed)
	}
	rec = doRequest(t, s, http.MethodGet, "/api/clients/laptop/config", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("config after delete: status = %d, want 404", rec.Code)
	}
}

func TestClientEndpointsWithoutManager(t *testing.T) {
	s := newTestServer(&mockDriver{})
	rec := doRequest(t, s, http.MethodGet, "/api/clients", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 when clients are disabled", rec.Code)
	}
}

func TestClientCreateDriverErrorRollsBack(t *testing.T) {
	d := &mockDriver{peerErr: errTest}
	s := newTestServer(d)
	s.SetClients(newTestClientsManager(t), testClientView)
	rec := doRequest(t, s, http.MethodPost, "/api/clients", `{"name":"x","endpoint":"e:1"}`)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	// The failed client must not stay in the registry.
	rec = doRequest(t, s, http.MethodGet, "/api/clients", "")
	list := decodeBody[struct {
		Clients []clients.Client `json:"clients"`
	}](t, rec)
	if len(list.Clients) != 0 {
		t.Fatalf("registry after rollback: %+v", list.Clients)
	}
}

func TestClientQR(t *testing.T) {
	s := newTestServer(&mockDriver{})
	s.SetClients(newTestClientsManager(t), testClientView)
	rec := doRequest(t, s, http.MethodPost, "/api/clients", `{"name":"phone","endpoint":"gw:51820"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: status = %d", rec.Code)
	}

	rec = doRequest(t, s, http.MethodGet, "/api/clients/phone/qr", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("qr: status = %d, body %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/png" {
		t.Fatalf("content-type = %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("cache-control = %q, want no-store (QR carries a private key)", cc)
	}
	body := rec.Body.Bytes()
	if len(body) < 100 || string(body[:8]) != "\x89PNG\r\n\x1a\n" {
		t.Fatalf("not a PNG (%d bytes)", len(body))
	}

	rec = doRequest(t, s, http.MethodGet, "/api/clients/ghost/qr", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("ghost qr: status = %d, want 404", rec.Code)
	}
}

// linkStubDriver reports the configured peer in DeviceStatus, so the
// aggregated peers listing has something to show.
type linkStubDriver struct{ mockDriver }

func (d *linkStubDriver) DeviceStatus(name string) (tunnel.Status, error) {
	st, err := d.mockDriver.DeviceStatus(name)
	if d.peer.PublicKey != "" {
		st.Peers = append(st.Peers, d.peer)
	}
	return st, err
}

// testLinkManager builds a node.Manager with the netlink layer stubbed out.
func testLinkManager(t *testing.T) *node.Manager {
	t.Helper()
	db, err := store.Open(t.TempDir() + "/state.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	m := node.NewManager(db, netip.MustParsePrefix("10.200.0.0/24"), 51820, "test-node")
	m.SetReviveForTest(func(rec store.DeviceRecord) (*node.Device, error) {
		return &node.Device{DeviceRecord: rec, Driver: &linkStubDriver{mockDriver{pubkey: rec.PublicKey}}}, nil
	})
	return m
}

// TestPairLinkFlow covers the multi-device pairing: node A issues a link
// token with a chosen protocol, node B applies it (getting its own device
// with the .2 address), and the answer token reuses the same link on A.
func TestPairLinkFlow(t *testing.T) {
	linksA := testLinkManager(t)
	linksB := testLinkManager(t)

	srvA := newTestServer(&mockDriver{})
	srvA.info.NodeID = testPubKey
	srvA.SetLinks(linksA)
	srvB := newTestServer(&mockDriver{})
	srvB.info.NodeID = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	srvB.SetLinks(linksB)

	// A generates an awg link token (its primary is wg — the point of the
	// exercise: the link protocol is chosen per link).
	rec := doRequest(t, srvA, http.MethodPost, "/api/pair/generate",
		`{"name":"node-a","endpoint":"10.0.0.1:51821","proto":"awg"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("generate: %d %s", rec.Code, rec.Body)
	}
	gen := decodeBody[struct {
		Token      string `json:"token"`
		Link       string `json:"link"`
		ListenPort int    `json:"listen_port"`
	}](t, rec)
	if gen.Link == "" || gen.ListenPort == 0 {
		t.Fatalf("generate response = %+v, want link id and port", gen)
	}
	tok, err := pairing.Decode(gen.Token)
	if err != nil {
		t.Fatalf("decode token: %v", err)
	}
	if tok.Proto != pairing.ProtoAWG || tok.Link != gen.Link || tok.NID != testPubKey {
		t.Fatalf("token = %+v", tok)
	}
	if tok.AWG == nil {
		t.Fatal("awg link token carries no amnezia params")
	}

	// B applies: it gets a device with the .2 address of A's /30.
	rec = doRequest(t, srvB, http.MethodPost, "/api/pair/apply", `{"token":"`+gen.Token+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	devB, ok := linksB.GetByLink(gen.Link)
	if !ok {
		t.Fatal("B has no device for the link")
	}
	if devB.Address != "10.200.0.2/32" || devB.Proto != pairing.ProtoAWG {
		t.Fatalf("B device = %+v", devB.DeviceRecord)
	}
	if devB.PeerNodeID != testPubKey || devB.PeerName != "node-a" {
		t.Fatalf("B peer identity = %+v", devB.DeviceRecord)
	}

	// B generates the answer token for the same link; A applies it and the
	// peer lands on A's existing link device.
	rec = doRequest(t, srvB, http.MethodPost, "/api/pair/generate",
		`{"name":"node-b","endpoint":"10.0.0.2:51822","proto":"awg","link":"`+gen.Link+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("answer generate: %d %s", rec.Code, rec.Body)
	}
	ans := decodeBody[struct {
		Token string `json:"token"`
	}](t, rec)
	rec = doRequest(t, srvA, http.MethodPost, "/api/pair/apply", `{"token":"`+ans.Token+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("answer apply: %d %s", rec.Code, rec.Body)
	}
	devA, _ := linksA.GetByLink(gen.Link)
	if devA.PeerPubKey == "" || devA.PeerNodeID != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" {
		t.Fatalf("A device peer = %+v", devA.DeviceRecord)
	}

	// Peers listing aggregates across devices with interface and protocol.
	rec = doRequest(t, srvA, http.MethodGet, "/api/peers", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("peers: %d %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"iface"`) || !strings.Contains(body, `"proto"`) {
		t.Fatalf("peers response lacks iface/proto: %s", body)
	}
}

// TestPairManualAnswerToken covers the manual two-node UI flow: A generates
// a token, B applies it with its own public endpoint and immediately gets
// the answer token for the SAME link, and A applies that answer — leaving
// exactly one link device per node with matching peers on both ends.
func TestPairManualAnswerToken(t *testing.T) {
	linksA := testLinkManager(t)
	linksB := testLinkManager(t)
	const nidB = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

	srvA := newTestServer(&mockDriver{})
	srvA.info.Name, srvA.info.NodeID = "entry", testPubKey
	srvA.SetLinks(linksA)
	srvB := newTestServer(&mockDriver{})
	srvB.info.Name, srvB.info.NodeID = "mid1", nidB
	srvB.SetLinks(linksB)

	rec := doRequest(t, srvA, http.MethodPost, "/api/pair/generate",
		`{"name":"entry","endpoint":"172.20.0.4:51820","proto":"wg","listen_port":52901}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("generate: %d %s", rec.Code, rec.Body)
	}
	gen := decodeBody[generateResponse](t, rec)

	// B applies with its public endpoint: no separate /pair/generate call.
	rec = doRequest(t, srvB, http.MethodPost, "/api/pair/apply",
		`{"token":"`+gen.Token+`","name":"mid1","endpoint":"172.20.0.2:51820"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	applied := decodeBody[applyResponse](t, rec)
	if applied.Link != gen.Link || applied.AnswerToken == "" {
		t.Fatalf("apply response = %+v, want link %q and an answer token", applied, gen.Link)
	}
	devB, ok := linksB.GetByLink(gen.Link)
	if !ok {
		t.Fatal("B has no link device")
	}
	ans, err := pairing.Decode(applied.AnswerToken)
	if err != nil {
		t.Fatalf("decode answer: %v", err)
	}
	if ans.Link != gen.Link || ans.Name != "mid1" || ans.NID != nidB ||
		ans.PubKey != devB.PublicKey || ans.Address != devB.Address ||
		ans.Endpoint != fmt.Sprintf("172.20.0.2:%d", devB.ListenPort) {
		t.Fatalf("answer token = %+v (devB=%+v)", ans, devB.DeviceRecord)
	}

	// A applies the answer token: its existing link device gets B's peer.
	rec = doRequest(t, srvA, http.MethodPost, "/api/pair/apply", `{"token":"`+applied.AnswerToken+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("answer apply: %d %s", rec.Code, rec.Body)
	}
	devA, _ := linksA.GetByLink(gen.Link)
	if devA.PeerPubKey != devB.PublicKey || devA.PeerName != "mid1" || devA.PeerAddr != devB.Address {
		t.Fatalf("A link peer = %+v, want B device %+v", devA.DeviceRecord, devB.DeviceRecord)
	}
	if got := len(linksA.Devices()); got != 1 {
		t.Fatalf("A has %d link devices, want 1 — answer created a new device", got)
	}
	if got := len(linksB.Devices()); got != 1 {
		t.Fatalf("B has %d link devices, want 1", got)
	}

	// Without endpoint, apply stays backwards-compatible (no answer token).
	rec = doRequest(t, srvB, http.MethodPost, "/api/pair/apply",
		`{"token":"`+gen.Token+`"}`)
	if got := decodeBody[applyResponse](t, rec).AnswerToken; got != "" {
		t.Fatalf("apply without endpoint returned answer token %q", got)
	}
}

// fakeClientRouter records per-client route calls.
type fakeClientRouter struct {
	ensured []string
	removed []string
}

func (f *fakeClientRouter) EnsureRoute(device string, addr netip.Prefix) error {
	f.ensured = append(f.ensured, device+" "+addr.String())
	return nil
}

func (f *fakeClientRouter) RemoveRoute(device string, addr netip.Prefix) error {
	f.removed = append(f.removed, device+" "+addr.String())
	return nil
}

// TestClientProtoChoice covers Sprint 7 client creation: a client created
// with a protocol different from the node's primary one binds to a
// dedicated per-protocol device; its config renders from that device's
// key, port and AmneziaWG parameters; delete removes the peer and route
// from that device.
func TestClientProtoChoice(t *testing.T) {
	links := testLinkManager(t)
	primary, err := links.EnsurePrimary("wg0", pairing.ProtoWG, 51820, "10.0.0.1/24", nil)
	if err != nil {
		t.Fatal(err)
	}

	s := newTestServer(&mockDriver{})
	s.SetLinks(links)
	s.SetClients(newTestClientsManager(t), testClientView)
	router := &fakeClientRouter{}
	s.SetClientRouter(router)

	// Create an AmneziaWG client on a WireGuard-primary node.
	rec := doRequest(t, s, http.MethodPost, "/api/clients",
		`{"name":"phone","endpoint":"gw.example:51820","proto":"awg"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	c := decodeBody[clients.Client](t, rec)
	if c.Device == "" || c.Device == primary.Name {
		t.Fatalf("client device = %q, want a dedicated device", c.Device)
	}
	dev, ok := links.Get(c.Device)
	if !ok {
		t.Fatalf("device %q not in the manager", c.Device)
	}
	if !dev.ClientDevice() || dev.Proto != pairing.ProtoAWG {
		t.Fatalf("client device = %+v", dev.DeviceRecord)
	}
	// The endpoint port is rewritten to the device listen port.
	if want := "gw.example:" + fmt.Sprint(dev.ListenPort); c.Endpoint != want {
		t.Fatalf("endpoint = %q, want %q", c.Endpoint, want)
	}
	// The peer landed on the client device, not on the primary.
	stub := dev.Driver.(*linkStubDriver)
	if stub.peer.PublicKey != c.PublicKey {
		t.Fatalf("peer on %s = %q, want the client key", dev.Name, stub.peer.PublicKey)
	}
	// A host route steers traffic to the client into its device.
	if len(router.ensured) != 1 || router.ensured[0] != dev.Name+" "+c.Prefix().String() {
		t.Fatalf("ensured routes = %v", router.ensured)
	}

	// The config renders from the client device: its key, its AWG params,
	// its endpoint.
	rec = doRequest(t, s, http.MethodGet, "/api/clients/phone/config", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("config: %d %s", rec.Code, rec.Body)
	}
	cfg := rec.Body.String()
	for _, want := range []string{
		"PublicKey = " + dev.PublicKey,
		"Jc = ",
		"Endpoint = " + c.Endpoint,
	} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("config missing %q\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, "PublicKey = "+primary.PublicKey) {
		t.Fatalf("config uses the primary key instead of the device key\n%s", cfg)
	}

	// A primary-protocol client still binds to the primary device and
	// needs no host route.
	rec = doRequest(t, s, http.MethodPost, "/api/clients",
		`{"name":"laptop","endpoint":"gw.example:51820"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create laptop: %d %s", rec.Code, rec.Body)
	}
	laptop := decodeBody[clients.Client](t, rec)
	if laptop.Device != "" {
		t.Fatalf("laptop device = %q, want the primary (empty)", laptop.Device)
	}
	if len(router.ensured) != 1 {
		t.Fatalf("primary client caused a route call: %v", router.ensured)
	}

	// Deleting the awg client removes the peer and the route from its
	// device.
	rec = doRequest(t, s, http.MethodDelete, "/api/clients/phone", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if len(router.removed) != 1 || router.removed[0] != dev.Name+" "+c.Prefix().String() {
		t.Fatalf("removed routes = %v", router.removed)
	}
	if len(stub.removed) != 1 || stub.removed[0] != c.PublicKey {
		t.Fatalf("removed peers = %v, want the client key", stub.removed)
	}

	// Unknown protocols are rejected.
	rec = doRequest(t, s, http.MethodPost, "/api/clients",
		`{"name":"x","endpoint":"e:1","proto":"openvpn"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown proto: %d, want 400", rec.Code)
	}
}

// TestCustomListenPortsAPI covers the listen_port request field: a pairing
// token is issued for a device on the requested port (the token endpoint
// carries it), a client device honors it, and conflicts are rejected.
func TestCustomListenPortsAPI(t *testing.T) {
	links := testLinkManager(t)
	if _, err := links.EnsurePrimary("wg0", pairing.ProtoWG, 51820, "10.0.0.1/24", nil); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(&mockDriver{})
	s.SetLinks(links)
	s.SetClients(newTestClientsManager(t), testClientView)

	// Pair generate with a custom port.
	rec := doRequest(t, s, http.MethodPost, "/api/pair/generate",
		`{"name":"node-a","endpoint":"10.0.0.1:51820","proto":"wg","listen_port":52900}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("generate: %d %s", rec.Code, rec.Body)
	}
	gen := decodeBody[struct {
		Token      string `json:"token"`
		ListenPort int    `json:"listen_port"`
	}](t, rec)
	if gen.ListenPort != 52900 {
		t.Fatalf("listen_port = %d, want 52900", gen.ListenPort)
	}
	tok, err := pairing.Decode(gen.Token)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(tok.Endpoint, ":52900") {
		t.Fatalf("token endpoint = %q, want the custom port", tok.Endpoint)
	}

	// The same port cannot back a second link.
	rec = doRequest(t, s, http.MethodPost, "/api/pair/generate",
		`{"name":"node-a","endpoint":"10.0.0.1:51820","proto":"wg","listen_port":52900}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("duplicate port: %d, want 400", rec.Code)
	}

	// A client device on a custom port; the rendered endpoint uses it.
	rec = doRequest(t, s, http.MethodPost, "/api/clients",
		`{"name":"phone","endpoint":"gw.example:51820","proto":"awg","listen_port":52910}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("client create: %d %s", rec.Code, rec.Body)
	}
	c := decodeBody[clients.Client](t, rec)
	if !strings.HasSuffix(c.Endpoint, ":52910") {
		t.Fatalf("client endpoint = %q, want the custom port", c.Endpoint)
	}
	// Requesting a different port for the existing awg device fails.
	rec = doRequest(t, s, http.MethodPost, "/api/clients",
		`{"name":"tablet","endpoint":"gw.example:51820","proto":"awg","listen_port":52911}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("mismatched port: %d, want 400", rec.Code)
	}
}
