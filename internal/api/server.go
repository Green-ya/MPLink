// Package api exposes the MPLink node control plane over HTTP: pairing token
// generation and application, and peer listing.
package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"mplink/internal/api/ui"
	"mplink/internal/clients"
	"mplink/internal/mesh"
	"mplink/internal/node"
	"mplink/internal/pairing"
	"mplink/internal/store"
	"mplink/internal/tunnel"
)

// maxBodySize caps request bodies; pairing payloads are a few hundred bytes.
const maxBodySize = 1 << 20

// NodeInfo is the identity the node presents through the API and the UI.
type NodeInfo struct {
	Name string `json:"name"`
	// NodeID is the node's stable identity (identity key public key). The
	// mesh routes by it; tunnel device keys come and go with links.
	NodeID string `json:"node_id"`
	// Proto is the node protocol: pairing.ProtoWG or pairing.ProtoAWG.
	Proto string `json:"proto"`
	// Role is the node's routing role: "node", "gateway" (serves LAN
	// prefixes) or "exit" (internet exit, advertises a default route).
	Role string `json:"role"`
	// AWG holds the node-wide AmneziaWG parameters when Proto is awg. They
	// are not secret (they travel inside pairing tokens) and are used to
	// pre-fill token generation.
	AWG *pairing.AWGParams `json:"awg,omitempty"`
}

// MeshService is the routing engine surface the API needs.
type MeshService interface {
	Receive(u mesh.Update) error
	Routes() []mesh.Route
	Neighbors() []mesh.NeighborStatus
	Originated() []netip.Prefix
}

// Server serves the node REST API. It implements http.Handler.
type Server struct {
	driver       tunnel.TunnelDriver
	iface        string
	info         NodeInfo
	links        *node.Manager // nil in legacy single-device mode
	mesh         MeshService
	clients      *clients.Manager
	cview        clients.View
	clientRoutes ClientRouter
	db           *store.DB
	afterRestore func()
	mux          *http.ServeMux
	token        string
}

// NewServer builds the API handler for the given tunnel driver, device name
// and node identity.
func NewServer(driver tunnel.TunnelDriver, iface string, info NodeInfo) *Server {
	s := &Server{driver: driver, iface: iface, info: info, mux: http.NewServeMux()}
	s.mux.HandleFunc("POST /api/pair/generate", s.handlePairGenerate)
	s.mux.HandleFunc("POST /api/pair/apply", s.handlePairApply)
	s.mux.HandleFunc("GET /api/peers", s.handlePeers)
	s.mux.HandleFunc("GET /api/node", s.handleNode)
	s.mux.HandleFunc("GET /{$}", s.handleIndex)
	s.registerLinkRoutes()
	s.registerDiagnosticsRoute()
	return s
}

// SetAuthToken enables bearer-token auth on every /api/* endpoint. An empty
// token disables auth (development mode). The embedded UI stays public: it
// holds no data and asks for the token in the browser. Mesh transport
// authenticates with the same token, so one deployment shares one token.
func (s *Server) SetAuthToken(token string) {
	s.token = token
}

// SetLinks attaches the multi-device link manager (Sprint 7). With it,
// pairing creates one tunnel device per link with a per-link protocol
// choice; without it the server keeps the legacy single-device behavior.
func (s *Server) SetLinks(m *node.Manager) {
	s.links = m
}

// SetMesh attaches the routing engine and registers its endpoints.
func (s *Server) SetMesh(m MeshService) {
	s.mesh = m
	s.mux.HandleFunc("POST /api/mesh/update", s.handleMeshUpdate)
	s.mux.HandleFunc("GET /api/routes", s.handleRoutes)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)
}

// handleMeshUpdate receives a routing table update from a neighbor.
func (s *Server) handleMeshUpdate(w http.ResponseWriter, r *http.Request) {
	var u mesh.Update
	if err := decodeJSON(w, r, &u); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.mesh.Receive(u); err != nil {
		var unk *mesh.UnknownNeighborError
		if errors.As(err, &unk) {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type routesResponse struct {
	Routes     []mesh.Route          `json:"routes"`
	Neighbors  []mesh.NeighborStatus `json:"neighbors"`
	Originated []netip.Prefix        `json:"originated"`
}

// handleRoutes returns the selected routes, link states and originated
// prefixes for the UI and debugging.
func (s *Server) handleRoutes(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, routesResponse{
		Routes:     s.mesh.Routes(),
		Neighbors:  s.mesh.Neighbors(),
		Originated: s.mesh.Originated(),
	})
}

// handleMetrics exposes the node and mesh state in the Prometheus text
// exposition format. Registered only when the mesh engine runs.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	infoLabels := fmt.Sprintf("name=%q,proto=%q,role=%q,public_key=%q",
		s.info.Name, s.info.Proto, s.info.Role, s.driver.PublicKey())
	b.WriteString("# HELP mplink_node_info Node identity (constant 1).\n")
	b.WriteString("# TYPE mplink_node_info gauge\n")
	fmt.Fprintf(&b, "mplink_node_info{%s} 1\n", infoLabels)

	b.WriteString("# HELP mplink_mesh_originated_prefixes Prefixes this node serves.\n")
	b.WriteString("# TYPE mplink_mesh_originated_prefixes gauge\n")
	fmt.Fprintf(&b, "mplink_mesh_originated_prefixes %d\n", len(s.mesh.Originated()))

	b.WriteString("# HELP mplink_mesh_link_up Mesh link state (1 up, 0 down).\n")
	b.WriteString("# TYPE mplink_mesh_link_up gauge\n")
	b.WriteString("# HELP mplink_mesh_link_rtt_us Smoothed link round-trip time.\n")
	b.WriteString("# TYPE mplink_mesh_link_rtt_us gauge\n")
	for _, n := range s.mesh.Neighbors() {
		labels := fmt.Sprintf("neighbor=%q,name=%q,role=%q,addr=%q",
			n.ID, n.Name, n.Role, n.Addr)
		up := 0
		if n.Up {
			up = 1
		}
		fmt.Fprintf(&b, "mplink_mesh_link_up{%s} %d\n", labels, up)
		fmt.Fprintf(&b, "mplink_mesh_link_rtt_us{%s} %d\n", labels, n.RTTus)
	}

	routes := s.mesh.Routes()
	b.WriteString("# HELP mplink_mesh_routes Selected mesh routes.\n")
	b.WriteString("# TYPE mplink_mesh_routes gauge\n")
	fmt.Fprintf(&b, "mplink_mesh_routes %d\n", len(routes))
	b.WriteString("# HELP mplink_mesh_route_metric Metric of a selected route.\n")
	b.WriteString("# TYPE mplink_mesh_route_metric gauge\n")
	for _, rt := range routes {
		labels := fmt.Sprintf("prefix=%q,source=%q,next_hop=%q",
			rt.Prefix.String(), rt.SourceID, rt.NextHop)
		fmt.Fprintf(&b, "mplink_mesh_route_metric{%s} %d\n", labels, rt.Metric)
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

// nodeResponse is the wire form of the node identity.
type nodeResponse struct {
	Name      string             `json:"name"`
	NodeID    string             `json:"node_id"`
	Proto     string             `json:"proto"`
	Role      string             `json:"role"`
	PublicKey string             `json:"public_key"`
	AWG       *pairing.AWGParams `json:"awg,omitempty"`
	// Devices lists every tunnel device with its protocol, so the UI can
	// show which protocol each link runs and offer protocol choices.
	Devices []deviceJSON `json:"devices,omitempty"`
}

// deviceJSON describes one tunnel device of the node.
type deviceJSON struct {
	Name         string `json:"name"`
	Proto        string `json:"proto"`
	ListenPort   int    `json:"listen_port"`
	PublicKey    string `json:"public_key"`
	Primary      bool   `json:"primary"`
	Link         string `json:"link,omitempty"`
	PeerName     string `json:"peer_name,omitempty"`
	PeerNodeID   string `json:"peer_node_id,omitempty"`
	PeerEndpoint string `json:"peer_endpoint,omitempty"`
}

// handleNode returns the node identity: name, stable node ID, protocol,
// role and the public key of the primary tunnel device.
func (s *Server) handleNode(w http.ResponseWriter, r *http.Request) {
	resp := nodeResponse{
		Name:      s.info.Name,
		NodeID:    s.info.NodeID,
		Proto:     s.info.Proto,
		Role:      s.info.Role,
		PublicKey: s.driver.PublicKey(),
		AWG:       s.info.AWG,
	}
	if s.links != nil {
		for _, dev := range s.links.Devices() {
			resp.Devices = append(resp.Devices, deviceJSON{
				Name:         dev.Name,
				Proto:        dev.Proto,
				ListenPort:   dev.ListenPort,
				PublicKey:    dev.PublicKey,
				Primary:      dev.Primary,
				Link:         dev.LinkID,
				PeerName:     dev.PeerName,
				PeerNodeID:   dev.PeerNodeID,
				PeerEndpoint: dev.PeerEndpoint,
			})
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleIndex serves the embedded single-page web UI. no-cache forces
// revalidation: a stale cached page would miss UI changes (e.g. the auth
// login overlay) and fail every API call silently.
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeFileFS(w, r, ui.FS, "index.html")
}

// ServeHTTP routes the request through the API mux, enforcing the bearer
// token on /api/* and /metrics when auth is enabled.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.token != "" && (r.URL.Path == "/metrics" ||
		(len(r.URL.Path) >= 5 && r.URL.Path[:5] == "/api/")) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")),
			[]byte("Bearer "+s.token)) != 1 {
			writeError(w, http.StatusUnauthorized, "missing or invalid bearer token")
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

// peerJSON is the wire form of a tunnel peer.
type peerJSON struct {
	PublicKey     string `json:"public_key"`
	Endpoint      string `json:"endpoint,omitempty"`
	AllowedIP     string `json:"allowed_ip"`
	Iface         string `json:"iface,omitempty"`
	Proto         string `json:"proto,omitempty"`
	LastHandshake string `json:"last_handshake,omitempty"`
	ReceiveBytes  int64  `json:"rx_bytes,omitempty"`
	TransmitBytes int64  `json:"tx_bytes,omitempty"`
}

type generateRequest struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
	Address  string `json:"address"`
	Proto    string `json:"proto"`
	Link     string `json:"link,omitempty"` // reuse the device of an existing pairing link
	// ListenPort selects the UDP listen port of the link device (0 or
	// absent = auto-allocate). Useful for deterministic NAT port mappings.
	ListenPort int                `json:"listen_port,omitempty"`
	AWG        *pairing.AWGParams `json:"awg,omitempty"`
}

type generateResponse struct {
	Token      string `json:"token"`
	Link       string `json:"link,omitempty"`
	ListenPort int    `json:"listen_port,omitempty"`
	Warning    string `json:"warning,omitempty"`
}

// handlePairGenerate issues a pairing token for this node. With the link
// manager attached, every token gets its own tunnel device with the
// requested protocol (wg or awg, independent of the node's primary
// protocol); the public key and timestamp come from the device.
func (s *Server) handlePairGenerate(w http.ResponseWriter, r *http.Request) {
	var req generateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.links != nil {
		s.handlePairGenerateLink(w, req)
		return
	}
	if req.Proto != s.info.Proto {
		writeError(w, http.StatusBadRequest,
			fmt.Sprintf("proto %q does not match this node's protocol %q", req.Proto, s.info.Proto))
		return
	}
	awg := req.AWG
	if awg == nil && req.Proto == pairing.ProtoAWG {
		// The node already runs AmneziaWG with its own parameters; offer
		// them in the token instead of asking the user to type them.
		awg = s.info.AWG
	}
	token, err := pairing.Encode(pairing.Token{
		Version:  pairing.Version,
		Name:     req.Name,
		NID:      s.info.NodeID,
		PubKey:   s.driver.PublicKey(),
		Endpoint: req.Endpoint,
		Address:  req.Address,
		Proto:    req.Proto,
		AWG:      awg,
		IssuedAt: time.Now().Unix(),
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, generateResponse{Token: token})
}

// handlePairGenerateLink issues a token backed by a per-link device.
func (s *Server) handlePairGenerateLink(w http.ResponseWriter, req generateRequest) {
	proto := req.Proto
	if proto == "" {
		proto = s.info.Proto
	}
	if proto != pairing.ProtoWG && proto != pairing.ProtoAWG {
		writeError(w, http.StatusBadRequest,
			fmt.Sprintf("unknown proto %q: want %q or %q", proto, pairing.ProtoWG, pairing.ProtoAWG))
		return
	}

	var dev *node.Device
	if req.Link != "" {
		var awg *pairing.AWGParams
		if proto == pairing.ProtoAWG {
			awg = req.AWG
			if awg == nil {
				d, ok := s.links.GetByLink(req.Link)
				if !ok {
					writeError(w, http.StatusNotFound, fmt.Sprintf("no device for link %q", req.Link))
					return
				}
				if d.Proto != pairing.ProtoAWG {
					p, err := tunnel.GenerateAWGParams()
					if err != nil {
						writeError(w, http.StatusInternalServerError, fmt.Sprintf("generate amnezia params: %v", err))
						return
					}
					pp := pairing.AWGParams(p)
					awg = &pp
				}
			}
		}
		d, err := s.links.ReconfigureLink(req.Link, proto, req.ListenPort, awg)
		if err != nil {
			writeError(w, linkErrorCode(err), fmt.Sprintf("reconfigure link %q: %v", req.Link, err))
			return
		}
		dev = d
	} else {
		var awg *pairing.AWGParams
		if proto == pairing.ProtoAWG {
			awg = req.AWG
			if awg == nil {
				p, err := tunnel.GenerateAWGParams()
				if err != nil {
					writeError(w, http.StatusInternalServerError, fmt.Sprintf("generate amnezia params: %v", err))
					return
				}
				pp := pairing.AWGParams(p)
				awg = &pp
			}
		}
		d, err := s.links.CreateLink(proto, node.NewLinkID(), awg, req.ListenPort)
		if err != nil {
			code := http.StatusInternalServerError
			if errors.Is(err, node.ErrPort) {
				code = http.StatusBadRequest
			}
			writeError(w, code, fmt.Sprintf("create link device: %v", err))
			return
		}
		dev = d
	}

	token, err := pairing.Encode(pairing.Token{
		Version:  pairing.Version,
		Name:     req.Name,
		NID:      s.info.NodeID,
		Link:     dev.LinkID,
		PubKey:   dev.PublicKey,
		Endpoint: endpointWithPort(req.Endpoint, dev.ListenPort),
		Address:  dev.Address,
		Proto:    dev.Proto,
		AWG:      dev.AWGParams(),
		IssuedAt: time.Now().Unix(),
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, generateResponse{
		Token: token, Link: dev.LinkID, ListenPort: dev.ListenPort, Warning: dev.Warning,
	})
}

// endpointWithPort replaces the port of endpoint with the device listen
// port: the caller provides the underlay host, the node owns the port
// allocation of its link devices.
func endpointWithPort(endpoint string, port int) string {
	if endpoint == "" {
		return "" // NATed node without a public address
	}
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		host = endpoint // no port given: the whole value is the host
	}
	return net.JoinHostPort(host, fmt.Sprint(port))
}

type applyRequest struct {
	Token string `json:"token"`
	// ListenPort selects the UDP listen port of the link device created
	// for the token (0 or absent = auto-allocate).
	ListenPort int `json:"listen_port,omitempty"`
	// Name and Endpoint describe THIS node. When Endpoint is set on a link
	// token, Apply also returns an answer token for the same link so the
	// issuer can complete the pairing in one step (manual two-node flow).
	Name     string `json:"name,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	// NAT requests an answer token with no endpoint for a node behind NAT
	// without a public address; the issuer then waits for this node to dial in.
	NAT bool `json:"nat,omitempty"`
}

type applyResponse struct {
	Peer        peerJSON `json:"peer"`
	Link        string   `json:"link,omitempty"`
	AnswerToken string   `json:"answer_token,omitempty"`
	Warning     string   `json:"warning,omitempty"`
}

// handlePairApply accepts a pairing token issued by another node and
// configures it as a peer. Link tokens (with a link ID) get their own
// device via the link manager; legacy tokens configure the primary device.
func (s *Server) handlePairApply(w http.ResponseWriter, r *http.Request) {
	var req applyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	tok, err := pairing.Decode(req.Token)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if tok.Link != "" && s.links != nil {
		dev, err := s.links.ApplyToken(tok, req.ListenPort)
		if err != nil {
			code := http.StatusInternalServerError
			if errors.Is(err, node.ErrPort) {
				code = http.StatusBadRequest
			}
			writeError(w, code, fmt.Sprintf("apply link token: %v", err))
			return
		}
		resp := applyResponse{
			Link:    dev.LinkID,
			Warning: dev.Warning,
			Peer: peerJSON{
				PublicKey: dev.PeerPubKey,
				Endpoint:  dev.PeerEndpoint,
				AllowedIP: dev.PeerAddr,
				Iface:     dev.Name,
				Proto:     dev.Proto,
			},
		}
		if resp.Peer.Endpoint == "" && resp.Warning == "" {
			resp.Warning = "peer token has no endpoint (NATed node) — this node will wait for the peer to dial in"
		}
		if req.Endpoint != "" || req.NAT {
			name := req.Name
			if name == "" {
				name = s.info.Name
			}
			ansEndpoint := ""
			if !req.NAT {
				ansEndpoint = endpointWithPort(req.Endpoint, dev.ListenPort)
			}
			ans, err := pairing.Encode(pairing.Token{
				Version:  pairing.Version,
				Name:     name,
				NID:      s.info.NodeID,
				Link:     dev.LinkID,
				PubKey:   dev.PublicKey,
				Endpoint: ansEndpoint,
				Address:  dev.Address,
				Proto:    dev.Proto,
				AWG:      dev.AWGParams(),
				IssuedAt: time.Now().Unix(),
			})
			if err != nil {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("encode answer token: %v", err))
				return
			}
			resp.AnswerToken = ans
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	if tok.Proto != s.info.Proto {
		writeError(w, http.StatusBadRequest,
			fmt.Sprintf("token proto %q does not match this node's protocol %q", tok.Proto, s.info.Proto))
		return
	}
	prefix, err := netip.ParsePrefix(tok.Address)
	if err != nil {
		// Unreachable: pairing.Decode already validated the address.
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if tok.AWG != nil {
		// AmneziaWG nodes only understand each other with matching magic
		// headers, so the applying node adopts the token's parameters.
		setter, ok := s.driver.(tunnel.AWGParamSetter)
		if !ok {
			writeError(w, http.StatusBadRequest,
				"token carries amnezia params but this node cannot apply them")
			return
		}
		if err := setter.SetAWGParams(s.iface, tunnel.AWGParams(*tok.AWG)); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("set amnezia params: %v", err))
			return
		}
		s.info.AWG = tok.AWG
	}
	peer := tunnel.Peer{
		PublicKey: tok.PubKey,
		Endpoint:  tok.Endpoint,
		AllowedIP: prefixToIPNet(prefix),
	}
	if err := s.driver.ConfigurePeer(s.iface, peer); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("configure peer: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, applyResponse{Peer: peerJSON{
		PublicKey: peer.PublicKey,
		Endpoint:  peer.Endpoint,
		AllowedIP: prefix.String(),
	}})
}

type peersResponse struct {
	Peers []peerJSON `json:"peers"`
}

// handlePeers lists the peers currently configured on the device.
func (s *Server) handlePeers(w http.ResponseWriter, r *http.Request) {
	resp := peersResponse{Peers: []peerJSON{}}
	if s.links != nil {
		// Aggregate peers across every tunnel device; each entry carries
		// the device (interface) and its protocol.
		for _, dev := range s.links.Devices() {
			status, err := dev.Driver.DeviceStatus(dev.Name)
			if err != nil {
				writeError(w, http.StatusInternalServerError,
					fmt.Sprintf("device status %s: %v", dev.Name, err))
				return
			}
			for _, p := range status.Peers {
				pj := peerJSON{
					PublicKey:     p.PublicKey,
					Endpoint:      p.Endpoint,
					AllowedIP:     p.AllowedIP.String(),
					Iface:         dev.Name,
					Proto:         dev.Proto,
					ReceiveBytes:  p.ReceiveBytes,
					TransmitBytes: p.TransmitBytes,
				}
				if !p.LastHandshake.IsZero() {
					pj.LastHandshake = p.LastHandshake.UTC().Format(time.RFC3339)
				}
				resp.Peers = append(resp.Peers, pj)
			}
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	status, err := s.driver.DeviceStatus(s.iface)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("device status: %v", err))
		return
	}
	resp.Peers = make([]peerJSON, 0, len(status.Peers))
	for _, p := range status.Peers {
		resp.Peers = append(resp.Peers, peerJSON{
			PublicKey: p.PublicKey,
			Endpoint:  p.Endpoint,
			AllowedIP: p.AllowedIP.String(),
		})
	}
	writeJSON(w, http.StatusOK, resp)
}

// prefixToIPNet converts a netip prefix to the net.IPNet form used by the
// tunnel layer.
func prefixToIPNet(p netip.Prefix) net.IPNet {
	return net.IPNet{
		IP:   p.Addr().AsSlice(),
		Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen()),
	}
}

// decodeJSON reads a JSON request body with a size cap.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	if r.Body == nil {
		return errors.New("request body is required")
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodySize))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("decode request JSON: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
