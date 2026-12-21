package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/skip2/go-qrcode"

	"mplink/internal/clients"
	"mplink/internal/node"
	"mplink/internal/pairing"
	"mplink/internal/tunnel"
)

// SetClients attaches the native-client manager (Sprint 6) and the node
// view used to render client configs, and registers the /api/clients
// endpoints. Clients are configured as plain tunnel peers with a static /32;
// they never join the mesh.
func (s *Server) SetClients(m *clients.Manager, v clients.View) {
	s.clients = m
	s.cview = v
	s.mux.HandleFunc("POST /api/clients", s.handleClientCreate)
	s.mux.HandleFunc("GET /api/clients", s.handleClientList)
	s.mux.HandleFunc("GET /api/clients/{name}/config", s.handleClientConfig)
	s.mux.HandleFunc("GET /api/clients/{name}/qr", s.handleClientQR)
	s.mux.HandleFunc("DELETE /api/clients/{name}", s.handleClientDelete)
}

// ClientRouter installs per-client host routes so traffic to a client
// reaches the tunnel device the client is bound to. Only clients on
// non-primary devices need one: the primary device's connected
// client-subnet route covers its own clients.
type ClientRouter interface {
	EnsureRoute(device string, addr netip.Prefix) error
	RemoveRoute(device string, addr netip.Prefix) error
}

// SetClientRouter attaches the per-client route installer (Sprint 7). It
// is only invoked for clients bound to a non-primary device.
func (s *Server) SetClientRouter(r ClientRouter) {
	s.clientRoutes = r
}

type createClientRequest struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"` // this node's endpoint as the client reaches it
	// Proto selects the tunnel protocol the client connects with (Sprint
	// 7): empty means the node's primary protocol; a different protocol
	// binds the client to a dedicated per-protocol client device.
	Proto string `json:"proto"`
	// ListenPort selects the UDP listen port of a newly created client
	// device (0 or absent = auto-allocate). It is an error to request a
	// port different from an already existing device's port.
	ListenPort int `json:"listen_port,omitempty"`
	// Routes optionally selects the explicit CIDR prefixes rendered into
	// the client's AllowedIPs instead of the node's automatic route set.
	Routes []string `json:"routes,omitempty"`
}

// maxClientRoutes caps an explicit client route list.
const maxClientRoutes = 64

// parseClientRoutes validates and normalizes (masked, deduplicated) CIDR
// prefixes for a client's AllowedIPs.
func parseClientRoutes(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > maxClientRoutes {
		return nil, fmt.Errorf("too many routes (%d, max %d)", len(raw), maxClientRoutes)
	}
	seen := make(map[netip.Prefix]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("invalid route %q: %w", s, err)
		}
		p = p.Masked()
		if !seen[p] {
			seen[p] = true
			out = append(out, p.String())
		}
	}
	if len(out) == 0 {
		return nil, errors.New("routes must contain at least one CIDR prefix")
	}
	return out, nil
}

// handleClientCreate registers a native client: allocates its address,
// generates keys and configures it as a tunnel peer with a static /32 on
// the device of the chosen protocol.
func (s *Server) handleClientCreate(w http.ResponseWriter, r *http.Request) {
	var req createClientRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !clientNameValid(req.Name) {
		writeError(w, http.StatusBadRequest, "invalid client name")
		return
	}
	routes, err := parseClientRoutes(req.Routes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	driver, iface, deviceName, endpoint := s.driver, s.iface, "", req.Endpoint
	if s.links != nil {
		dev, err := s.clientDevice(req.Proto, req.ListenPort)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		driver, iface = dev.Driver, dev.Name
		endpoint = endpointWithPort(req.Endpoint, dev.ListenPort)
		if !dev.Primary {
			deviceName = dev.Name
		}
	} else if req.Proto != "" && req.Proto != s.info.Proto {
		writeError(w, http.StatusBadRequest,
			fmt.Sprintf("proto %q does not match this node's protocol %q", req.Proto, s.info.Proto))
		return
	}

	c, err := s.clients.CreateWithRoutes(req.Name, endpoint, deviceName, routes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	peer := tunnel.Peer{PublicKey: c.PublicKey, AllowedIP: c.AllowedIPNet()}
	if err := driver.ConfigurePeer(iface, peer); err != nil {
		_ = s.clients.Delete(c.Name) // roll back the registry
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("configure peer: %v", err))
		return
	}
	if deviceName != "" && s.clientRoutes != nil {
		if err := s.clientRoutes.EnsureRoute(iface, c.Prefix()); err != nil {
			_ = driver.RemovePeer(iface, c.PublicKey)
			_ = s.clients.Delete(c.Name)
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("client route: %v", err))
			return
		}
	}
	writeJSON(w, http.StatusCreated, c)
}

// clientDevice resolves the device a client of the given protocol attaches
// to, creating the dedicated per-protocol client device on first use. An
// empty proto means the node's primary protocol; port (0 = auto) selects
// the listen port of a newly created device.
func (s *Server) clientDevice(proto string, port int) (*node.Device, error) {
	if proto == "" {
		proto = s.info.Proto
	}
	if proto != pairing.ProtoWG && proto != pairing.ProtoAWG {
		return nil, fmt.Errorf("unknown proto %q: want %q or %q", proto, pairing.ProtoWG, pairing.ProtoAWG)
	}
	var awg *pairing.AWGParams
	if proto == pairing.ProtoAWG {
		p, err := tunnel.GenerateAWGParams()
		if err != nil {
			return nil, fmt.Errorf("generate amnezia params: %w", err)
		}
		pp := pairing.AWGParams(p)
		awg = &pp
	}
	return s.links.EnsureClientDevice(proto, awg, port)
}

// clientView builds the render view of the device the client is bound to:
// its public key, protocol, AmneziaWG parameters and listen endpoint. The
// routed prefixes (AllowedIPs) come from the client's explicit route set
// when present, else from the node-wide base view.
func (s *Server) clientView(c clients.Client) clients.View {
	v := s.cview
	if len(c.Routes) > 0 {
		prefixes := make([]netip.Prefix, 0, len(c.Routes))
		for _, r := range c.Routes {
			if p, err := netip.ParsePrefix(r); err == nil {
				prefixes = append(prefixes, p)
			}
		}
		if len(prefixes) > 0 {
			v.AllowedIPs = prefixes
		}
	}
	if s.links == nil {
		return v
	}
	dev, ok := s.links.Primary()
	if c.Device != "" {
		if d, found := s.links.Get(c.Device); found {
			dev, ok = d, true
		}
	}
	if ok {
		v.PublicKey = dev.PublicKey
		v.Proto = dev.Proto
		v.AWG = dev.AWGParams()
	}
	return v
}

// handleClientList returns all registered clients, without private keys.
func (s *Server) handleClientList(w http.ResponseWriter, r *http.Request) {
	list := s.clients.List()
	for i := range list {
		list[i].PrivateKey = ""
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": list})
}

// handleClientConfig renders the client configuration as downloadable text
// in the requested format (?format=wg|mikrotik, default wg).
func (s *Server) handleClientConfig(w http.ResponseWriter, r *http.Request) {
	c, ok := s.clients.Get(r.PathValue("name"))
	if !ok {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = clients.FormatWG
	}
	out, err := clients.Render(c, s.clientView(c), format)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ext := "conf"
	if format == clients.FormatMikroTik {
		ext = "rsc"
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf(`attachment; filename="mplink-%s-%s.%s"`, c.Name, format, ext))
	_, _ = w.Write([]byte(out))
}

// handleClientDelete removes the client peer from its device and the
// registry.
func (s *Server) handleClientDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	c, ok := s.clients.Get(name)
	if !ok {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	driver, iface := s.driver, s.iface
	if s.links != nil {
		// The peer lives on the client's device; when the device is
		// already gone the peer went with it and only the registry entry
		// remains to be dropped.
		dev, found := s.links.Primary()
		if c.Device != "" {
			dev, found = s.links.Get(c.Device)
		}
		if !found {
			if err := s.clients.Delete(name); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
			return
		}
		driver, iface = dev.Driver, dev.Name
	}
	if err := driver.RemovePeer(iface, c.PublicKey); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("remove peer: %v", err))
		return
	}
	if c.Device != "" && s.clientRoutes != nil {
		_ = s.clientRoutes.RemoveRoute(iface, c.Prefix())
	}
	if err := s.clients.Delete(name); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleClientQR renders the client configuration as a PNG QR code for
// mobile import (WireGuard/Amnezia apps scan it). ?format=wg|mikrotik,
// default wg; ?size=N pixels (128-1024, default 320).
func (s *Server) handleClientQR(w http.ResponseWriter, r *http.Request) {
	c, ok := s.clients.Get(r.PathValue("name"))
	if !ok {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = clients.FormatWG
	}
	out, err := clients.Render(c, s.clientView(c), format)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	size := 320
	if v := r.URL.Query().Get("size"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 128 && n <= 1024 {
			size = n
		}
	}
	png, err := qrcode.Encode(out, qrcode.Medium, size)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("qr encode: %v", err))
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store") // the QR carries a private key
	_, _ = w.Write(png)
}

// clientNameValid rejects names that would break URLs or config files.
func clientNameValid(name string) bool {
	return name != "" && !strings.ContainsAny(name, "/\\?# \t\n")
}
