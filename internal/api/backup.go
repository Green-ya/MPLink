package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"

	"github.com/advanced-wg/awgctrl-go/wgtypes"

	"mplink/internal/store"
)

// SetBackup enables GET/POST /api/backup: exporting and restoring the node's
// persistent state (identity, tunnel devices, native clients). afterRestore
// is invoked once live devices and the client registry have been reloaded so
// the caller can re-apply client peers and host routes.
func (s *Server) SetBackup(db *store.DB, afterRestore func()) {
	s.db = db
	s.afterRestore = afterRestore
	s.mux.HandleFunc("GET /api/backup", s.handleBackupExport)
	s.mux.HandleFunc("POST /api/backup", s.handleBackupRestore)
}

// handleBackupExport downloads the node's persistent state as one JSON
// document. The payload contains private keys, so it is never cached and is
// guarded by the admin bearer token like every /api/* endpoint.
func (s *Server) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		writeError(w, http.StatusNotImplemented, "backup is not configured on this server")
		return
	}
	b, err := s.db.CurrentBackup()
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("export backup: %v", err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf(`attachment; filename="mplink-backup-%s-%d.json"`, s.info.Name, b.ExportedAt))
	writeJSON(w, http.StatusOK, b)
}

type restoreResponse struct {
	OK              bool `json:"ok"`
	IdentityChanged bool `json:"identity_changed"`
	Devices         int  `json:"devices"`
	Clients         int  `json:"clients"`
}

// handleBackupRestore validates a backup, replaces the persisted state in a
// single transaction and brings the devices, peers and routes back up.
// Overwriting a node that already has links or clients requires ?force=1.
func (s *Server) handleBackupRestore(w http.ResponseWriter, r *http.Request) {
	if s.db == nil || s.links == nil {
		writeError(w, http.StatusNotImplemented, "backup restore requires the device manager and state store")
		return
	}
	var b store.Backup
	if err := decodeJSON(w, r, &b); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.validateBackup(b); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if r.URL.Query().Get("force") != "1" && s.hasState() {
		writeError(w, http.StatusConflict,
			"node already has links or clients; pass force=1 to overwrite them")
		return
	}

	// Drop stale per-client host routes before replacing the device set.
	if s.clients != nil && s.clientRoutes != nil {
		for _, c := range s.clients.List() {
			if c.Device == "" {
				continue
			}
			if dev, ok := s.links.Get(c.Device); ok {
				_ = s.clientRoutes.RemoveRoute(dev.Name, c.Prefix())
			}
		}
	}
	if err := s.db.ReplaceBackup(b); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("persist backup: %v", err))
		return
	}
	if err := s.links.Reload(); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("restore devices: %v", err))
		return
	}
	primary, ok := s.links.Primary()
	if !ok {
		writeError(w, http.StatusInternalServerError, "restore devices: backup has no primary device")
		return
	}
	identityChanged := s.info.NodeID != b.Identity.PublicKey
	s.driver = primary.Driver
	s.iface = primary.Name
	s.info.NodeID = b.Identity.PublicKey
	s.info.Proto = primary.Proto
	s.info.AWG = primary.AWGParams()

	if s.clients != nil {
		if err := s.clients.Reload(); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if s.afterRestore != nil {
			s.afterRestore()
		}
	}
	writeJSON(w, http.StatusOK, restoreResponse{
		OK:              true,
		IdentityChanged: identityChanged,
		Devices:         len(b.Devices),
		Clients:         len(b.Clients),
	})
}

// hasState reports whether the node holds anything beyond a fresh primary
// device and an empty client registry.
func (s *Server) hasState() bool {
	for _, dev := range s.links.Devices() {
		if !dev.Primary {
			return true
		}
	}
	return s.clients != nil && len(s.clients.List()) > 0
}

// validateBackup checks the whole snapshot before anything is overwritten,
// so a malformed file can never leave the node half-restored.
func (s *Server) validateBackup(b store.Backup) error {
	if b.Version != store.BackupVersion {
		return fmt.Errorf("unsupported backup version %d (want %d)", b.Version, store.BackupVersion)
	}
	if err := checkKeypair(b.Identity.PrivateKey, b.Identity.PublicKey); err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	if len(b.Devices) == 0 {
		return errors.New("backup contains no devices")
	}
	names := make(map[string]bool, len(b.Devices))
	ports := make(map[int]bool, len(b.Devices))
	links := make(map[string]bool)
	primaries := 0
	for _, d := range b.Devices {
		if d.Name == "" || len(d.Name) > 15 {
			return fmt.Errorf("device %q: invalid interface name", d.Name)
		}
		if names[d.Name] {
			return fmt.Errorf("duplicate device name %q", d.Name)
		}
		names[d.Name] = true
		if d.Proto != "wg" && d.Proto != "awg" {
			return fmt.Errorf("device %s: unknown proto %q", d.Name, d.Proto)
		}
		if d.ListenPort < 1 || d.ListenPort > 65535 {
			return fmt.Errorf("device %s: listen port %d out of range", d.Name, d.ListenPort)
		}
		if ports[d.ListenPort] {
			return fmt.Errorf("device %s: duplicate listen port %d", d.Name, d.ListenPort)
		}
		ports[d.ListenPort] = true
		if err := checkKeypair(d.PrivateKey, d.PublicKey); err != nil {
			return fmt.Errorf("device %s: %w", d.Name, err)
		}
		if d.Address != "" {
			if _, err := netip.ParsePrefix(d.Address); err != nil {
				return fmt.Errorf("device %s: bad address: %w", d.Name, err)
			}
		}
		if d.PeerPubKey != "" {
			if _, err := wgtypes.ParseKey(d.PeerPubKey); err != nil {
				return fmt.Errorf("device %s: bad peer key", d.Name)
			}
			if _, err := netip.ParsePrefix(d.PeerAddr); err != nil {
				return fmt.Errorf("device %s: bad peer address: %w", d.Name, err)
			}
		}
		if d.AWG != "" {
			var p json.RawMessage
			if err := json.Unmarshal([]byte(d.AWG), &p); err != nil {
				return fmt.Errorf("device %s: bad awg params: %w", d.Name, err)
			}
		}
		if d.LinkID != "" {
			if links[d.LinkID] {
				return fmt.Errorf("duplicate link id %q", d.LinkID)
			}
			links[d.LinkID] = true
		}
		if d.Primary {
			primaries++
		}
	}
	if primaries != 1 {
		return fmt.Errorf("backup must contain exactly one primary device, got %d", primaries)
	}

	if len(b.Clients) > 0 && s.clients == nil {
		return errors.New("backup contains clients but this node has no -client-subnet configured")
	}
	clientNames := make(map[string]bool, len(b.Clients))
	clientAddrs := make(map[netip.Addr]bool, len(b.Clients))
	for _, c := range b.Clients {
		if !clientNameValid(c.Name) || len(c.Name) > 64 {
			return fmt.Errorf("client %q: invalid name", c.Name)
		}
		if clientNames[c.Name] {
			return fmt.Errorf("duplicate client %q", c.Name)
		}
		clientNames[c.Name] = true
		p, err := netip.ParsePrefix(c.Address)
		if err != nil || !s.clients.Subnet().Contains(p.Addr()) {
			return fmt.Errorf("client %s: address %q outside client subnet", c.Name, c.Address)
		}
		if clientAddrs[p.Addr()] {
			return fmt.Errorf("client %s: duplicate address %s", c.Name, c.Address)
		}
		clientAddrs[p.Addr()] = true
		if err := checkKeypair(c.PrivateKey, c.PublicKey); err != nil {
			return fmt.Errorf("client %s: %w", c.Name, err)
		}
		if c.Device != "" && !names[c.Device] {
			return fmt.Errorf("client %s: unknown device %q", c.Name, c.Device)
		}
		if _, err := parseClientRoutes(c.Routes); err != nil {
			return fmt.Errorf("client %s: %w", c.Name, err)
		}
	}
	return nil
}

// checkKeypair verifies that priv is a valid WireGuard key and matches pub.
func checkKeypair(priv, pub string) error {
	key, err := wgtypes.ParseKey(priv)
	if err != nil {
		return errors.New("invalid private key")
	}
	if key.PublicKey().String() != pub {
		return errors.New("public key does not match private key")
	}
	return nil
}
