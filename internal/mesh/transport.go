package mesh

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// HTTPTransport exchanges routing data with neighbors over the tunnel by
// reusing the node REST API: GET /api/node doubles as a link probe that also
// verifies the neighbor's identity, and POST /api/mesh/update carries table
// updates.
type HTTPTransport struct {
	Port   int
	Client *http.Client
	// Token, when set, is sent as the API bearer token. Mesh peers belong to
	// one deployment and share its admin token.
	Token string
}

// NewHTTPTransport returns a transport targeting the given API port.
func NewHTTPTransport(port int) *HTTPTransport {
	return &HTTPTransport{Port: port, Client: &http.Client{}}
}

// Ping measures the round trip to the neighbor's API and returns the
// identity it presents (node ID is its WireGuard public key).
func (t *HTTPTransport) Ping(ctx context.Context, addr netip.Addr) (time.Duration, PeerInfo, error) {
	url := "http://" + net.JoinHostPort(addr.String(), fmt.Sprint(t.Port)) + "/api/node"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, PeerInfo{}, err
	}
	client := t.Client
	if client == nil {
		client = http.DefaultClient
	}
	start := time.Now()
	if t.Token != "" {
		req.Header.Set("Authorization", "Bearer "+t.Token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, PeerInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, PeerInfo{}, fmt.Errorf("mesh: ping: HTTP %d", resp.StatusCode)
	}
	var body struct {
		PublicKey string `json:"public_key"`
		NodeID    string `json:"node_id"`
		Name      string `json:"name"`
		Role      string `json:"role"`
		Devices   []struct {
			PublicKey string `json:"public_key"`
		} `json:"devices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return 0, PeerInfo{}, fmt.Errorf("mesh: ping: decode: %w", err)
	}
	info := PeerInfo{ID: body.PublicKey, NodeID: body.NodeID, Name: body.Name, Role: body.Role}
	for _, d := range body.Devices {
		info.DeviceKeys = append(info.DeviceKeys, d.PublicKey)
	}
	return time.Since(start), info, nil
}

// Advertise sends one table update to the neighbor.
func (t *HTTPTransport) Advertise(ctx context.Context, addr netip.Addr, u Update) error {
	payload, err := json.Marshal(u)
	if err != nil {
		return err
	}
	url := "http://" + net.JoinHostPort(addr.String(), fmt.Sprint(t.Port)) + "/api/mesh/update"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if t.Token != "" {
		req.Header.Set("Authorization", "Bearer "+t.Token)
	}
	client := t.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("mesh: advertise: HTTP %d", resp.StatusCode)
	}
	return nil
}
