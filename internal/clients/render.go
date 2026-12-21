package clients

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"mplink/internal/pairing"
)

// Config formats supported by Render.
const (
	FormatWG       = "wg"       // wg-quick / Amnezia app (includes AWG params for awg nodes)
	FormatMikroTik = "mikrotik" // RouterOS v7 CLI script
)

// View is the node-side information a client config needs.
type View struct {
	// PublicKey is the node (server) tunnel public key.
	PublicKey string
	// Proto is the node protocol: pairing.ProtoWG or pairing.ProtoAWG.
	Proto string
	// AWG holds the node AmneziaWG parameters when Proto is awg.
	AWG *pairing.AWGParams
	// AllowedIPs are the prefixes the client routes through the tunnel:
	// the mesh range and the node's served prefixes (and 0.0.0.0/0 for a
	// full-tunnel exit).
	AllowedIPs []netip.Prefix
}

// Render produces the client configuration text in the requested format.
func Render(c Client, v View, format string) (string, error) {
	switch format {
	case FormatWG:
		return renderWGQuick(c, v), nil
	case FormatMikroTik:
		return renderMikroTik(c, v), nil
	}
	return "", fmt.Errorf("clients: unknown config format %q", format)
}

// allowedIPs renders the comma-separated AllowedIPs list shared by all
// formats.
func allowedIPs(v View) string {
	parts := make([]string, 0, len(v.AllowedIPs))
	for _, p := range v.AllowedIPs {
		parts = append(parts, p.String())
	}
	return strings.Join(parts, ", ")
}

// hostPort splits the endpoint for the RouterOS script, which takes the host
// and the port as separate peer properties.
func hostPort(endpoint string) (string, string) {
	host, port, err := net.SplitHostPort(endpoint)
	if err == nil {
		return host, port
	}
	// Hostname endpoints without a port — fall back to the WG default.
	return endpoint, "51820"
}

// renderWGQuick emits a wg-quick compatible file; AmneziaWG nodes add the
// obfuscation parameters understood by Amnezia clients.
func renderWGQuick(c Client, v View) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", c.PrivateKey)
	fmt.Fprintf(&b, "Address = %s\n", c.Address)
	if v.Proto == pairing.ProtoAWG && v.AWG != nil {
		fmt.Fprintf(&b, "Jc = %d\nJmin = %d\nJmax = %d\nS1 = %d\nS2 = %d\n",
			v.AWG.Jc, v.AWG.Jmin, v.AWG.Jmax, v.AWG.S1, v.AWG.S2)
		fmt.Fprintf(&b, "H1 = %s\nH2 = %s\nH3 = %s\nH4 = %s\n",
			v.AWG.H1, v.AWG.H2, v.AWG.H3, v.AWG.H4)
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", v.PublicKey)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", allowedIPs(v))
	fmt.Fprintf(&b, "Endpoint = %s\n", c.Endpoint)
	b.WriteString("PersistentKeepalive = 25\n")
	return b.String()
}

// renderMikroTik emits a RouterOS v7 CLI script: interface, address, peer.
// Paste it into a MikroTik terminal (or import as .rsc).
func renderMikroTik(c Client, v View) string {
	host, port := hostPort(c.Endpoint)
	var b strings.Builder
	b.WriteString("# MPLink client config for RouterOS v7\n")
	fmt.Fprintf(&b, "/interface wireguard add name=mplink private-key=\"%s\"\n", c.PrivateKey)
	fmt.Fprintf(&b, "/ip address add address=%s interface=mplink\n", c.Address)
	fmt.Fprintf(&b, "/interface wireguard peers add interface=mplink public-key=\"%s\" "+
		"endpoint-address=%s endpoint-port=%s allowed-address=%s persistent-keepalive=25s\n",
		v.PublicKey, host, port, allowedIPs(v))
	return b.String()
}
