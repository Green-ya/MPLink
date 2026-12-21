package api

import (
	"fmt"
	"net/http"
	"time"

	"mplink/internal/mesh"
)

// linkDiagnostic summarizes the live state of one tunnel device and explains
// why a link may be down (Sprint 9).
type linkDiagnostic struct {
	Link          string   `json:"link,omitempty"`
	Iface         string   `json:"iface"`
	Proto         string   `json:"proto"`
	Role          string   `json:"role"`
	ConfigPort    int      `json:"config_port"`
	KernelPort    int      `json:"kernel_port"`
	Address       string   `json:"address,omitempty"`
	PeerName      string   `json:"peer_name,omitempty"`
	PeerEndpoint  string   `json:"peer_endpoint,omitempty"`
	LastHandshake string   `json:"last_handshake,omitempty"`
	HandshakeAgeS int64    `json:"handshake_age_s"` // -1 = never
	RxBytes       int64    `json:"rx_bytes"`
	TxBytes       int64    `json:"tx_bytes"`
	MeshUp        bool     `json:"mesh_up"`
	MeshError     string   `json:"mesh_error,omitempty"`
	Issues        []string `json:"issues,omitempty"`
}

type diagnosticsResponse struct {
	Devices []linkDiagnostic `json:"devices"`
}

func (s *Server) registerDiagnosticsRoute() {
	s.mux.HandleFunc("GET /api/diagnostics", s.handleDiagnostics)
}

// handleDiagnostics inspects every tunnel device, its kernel peer telemetry
// and the mesh probe state, returning actionable issues for the UI.
func (s *Server) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	resp := diagnosticsResponse{Devices: []linkDiagnostic{}}
	if s.links == nil {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	var neighbors []mesh.NeighborStatus
	if s.mesh != nil {
		neighbors = s.mesh.Neighbors()
	}
	now := time.Now()
	for _, dev := range s.links.Devices() {
		d := linkDiagnostic{
			Link:          dev.LinkID,
			Iface:         dev.Name,
			Proto:         dev.Proto,
			ConfigPort:    dev.ListenPort,
			Address:       dev.Address,
			PeerName:      dev.PeerName,
			PeerEndpoint:  dev.PeerEndpoint,
			HandshakeAgeS: -1,
		}
		switch {
		case dev.Primary:
			d.Role = "primary"
		case dev.LinkID != "":
			d.Role = "link"
		default:
			d.Role = "clients"
		}

		status, err := dev.Driver.DeviceStatus(dev.Name)
		if err != nil {
			d.Issues = append(d.Issues, "kernel device unreadable: "+err.Error())
			resp.Devices = append(resp.Devices, d)
			continue
		}
		d.KernelPort = status.ListenPort
		if status.ListenPort != 0 && status.ListenPort != dev.ListenPort {
			d.Issues = append(d.Issues, fmt.Sprintf(
				"listen port mismatch: state expects %d, kernel has %d (device was recreated or restored with a different port)",
				dev.ListenPort, status.ListenPort))
		}

		if dev.LinkID != "" {
			if dev.PeerPubKey == "" {
				d.Issues = append(d.Issues, "pending pairing: no peer token applied on this link yet")
			} else if len(status.Peers) == 0 {
				d.Issues = append(d.Issues, "paired in state, but no peer is configured on the kernel device")
			}
		}

		for _, p := range status.Peers {
			d.RxBytes += p.ReceiveBytes
			d.TxBytes += p.TransmitBytes
			if !p.LastHandshake.IsZero() && (d.LastHandshake == "" || p.LastHandshake.After(now.Add(-time.Duration(d.HandshakeAgeS)*time.Second))) {
				d.LastHandshake = p.LastHandshake.UTC().Format(time.RFC3339)
				d.HandshakeAgeS = int64(now.Sub(p.LastHandshake).Seconds())
			}
			for _, n := range neighbors {
				if n.ID != p.PublicKey {
					continue
				}
				d.MeshUp = n.Up
				d.MeshError = n.LastError
			}
		}

		if dev.LinkID != "" && dev.PeerPubKey != "" && len(status.Peers) > 0 {
			d.Issues = append(d.Issues, classifyLink(dev.PeerEndpoint, d.HandshakeAgeS, d.RxBytes, d.TxBytes, d.MeshUp, d.MeshError)...)
		}
		resp.Devices = append(resp.Devices, d)
	}
	writeJSON(w, http.StatusOK, resp)
}

// classifyLink turns raw counters and probe errors into a plain diagnosis.
func classifyLink(endpoint string, ageS, rx, tx int64, meshUp bool, meshErr string) []string {
	var out []string
	if ageS < 0 {
		switch {
		case endpoint == "":
			out = append(out, "no handshake yet: peer has no public endpoint (NAT) — this node waits for the peer to dial in")
		case tx > 0 && rx == 0:
			out = append(out, fmt.Sprintf(
				"no handshake: sent %d bytes to %s, received 0 — UDP is blocked or misrouted (check peer firewall/security group, NAT mapping and MPLINK port range)",
				tx, endpoint))
		default:
			out = append(out, "no handshake completed yet")
		}
	} else if ageS > 180 {
		out = append(out, fmt.Sprintf("last handshake was %ds ago — tunnel is stale or unreachable", ageS))
	}
	if meshErr != "" {
		hint := ""
		if ageS >= 0 && ageS <= 180 {
			hint = " (tunnel handshake works; check that MPLINK_ADMIN_TOKEN matches on both nodes)"
		}
		out = append(out, "mesh probe failed: "+meshErr+hint)
	}
	if meshUp && len(out) == 0 {
		return nil
	}
	return out
}
