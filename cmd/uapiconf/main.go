// Command uapiconf applies a wg-quick-style client config to a
// WireGuard/AmneziaWG device through the forked awgctrl-go client, then
// assigns the interface address and AllowedIPs routes via netlink.
//
// It exists for acceptance testing of the native-client configurator on
// hosts where vendor tools are unavailable (Alpine has no amneziawg-tools):
// a userspace amneziawg-go daemon creates the device and its uapi socket,
// and uapiconf programs it exactly the way `awg setconf` + `ip` would.
// Because it talks to the device through wgctrl, the same binary also
// configures kernel devices when the module is present.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	wgctrl "github.com/advanced-wg/awgctrl-go"
	"github.com/advanced-wg/awgctrl-go/wgtypes"
	"github.com/vishvananda/netlink"
)

func main() {
	device := flag.String("device", "", "device name to configure (e.g. awg0)")
	config := flag.String("config", "", "path to a wg-quick-style client config")
	flag.Parse()
	if *device == "" || *config == "" {
		fmt.Fprintln(os.Stderr, "usage: uapiconf -device <name> -config <file>")
		os.Exit(2)
	}
	if err := run(*device, *config); err != nil {
		fmt.Fprintf(os.Stderr, "uapiconf: %v\n", err)
		os.Exit(1)
	}
}

// clientConfig is the parsed subset of a wg-quick-style config that the
// MPLink configurator renders for native clients.
type clientConfig struct {
	privateKey string
	address    string
	awgInts    map[string]int    // Jc, Jmin, Jmax, S1, S2 (present only for AWG)
	awgHeaders map[string]string // H1-H4
	peerKey    string
	endpoint   string
	allowedIPs []string
	keepalive  int
}

func run(device, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cc, err := parseConfig(string(data))
	if err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}

	priv, err := wgtypes.ParseKey(cc.privateKey)
	if err != nil {
		return fmt.Errorf("private key: %w", err)
	}
	pub, err := wgtypes.ParseKey(cc.peerKey)
	if err != nil {
		return fmt.Errorf("peer public key: %w", err)
	}
	endpoint, err := net.ResolveUDPAddr("udp", cc.endpoint)
	if err != nil {
		return fmt.Errorf("resolve endpoint %q: %w", cc.endpoint, err)
	}
	peer := wgtypes.PeerConfig{
		PublicKey:  pub,
		Endpoint:   endpoint,
		AllowedIPs: make([]net.IPNet, 0, len(cc.allowedIPs)),
	}
	for _, s := range cc.allowedIPs {
		_, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			return fmt.Errorf("allowed ip %q: %w", s, err)
		}
		peer.AllowedIPs = append(peer.AllowedIPs, *ipNet)
	}
	if cc.keepalive > 0 {
		d := time.Duration(cc.keepalive) * time.Second
		peer.PersistentKeepaliveInterval = &d
	}

	cfg := wgtypes.Config{PrivateKey: &priv, Peers: []wgtypes.PeerConfig{peer}}
	applyAWG(&cfg, cc)

	client, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("wgctrl client: %w", err)
	}
	defer client.Close()
	if err := client.ConfigureDevice(context.Background(), device, cfg); err != nil {
		return fmt.Errorf("configure %s: %w", device, err)
	}

	link, err := netlink.LinkByName(device)
	if err != nil {
		return fmt.Errorf("find %s: %w", device, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("bring up %s: %w", device, err)
	}
	addr, err := netlink.ParseAddr(cc.address)
	if err != nil {
		return fmt.Errorf("address %q: %w", cc.address, err)
	}
	if err := netlink.AddrReplace(link, addr); err != nil {
		return fmt.Errorf("assign %s to %s: %w", cc.address, device, err)
	}
	for i := range peer.AllowedIPs {
		route := &netlink.Route{LinkIndex: link.Attrs().Index, Dst: &peer.AllowedIPs[i]}
		if err := netlink.RouteReplace(route); err != nil {
			return fmt.Errorf("route %s dev %s: %w", peer.AllowedIPs[i], device, err)
		}
	}
	fmt.Printf("uapiconf: %s configured from %s (%s, %d allowed ips)\n",
		device, path, protoName(cc), len(peer.AllowedIPs))
	return nil
}

func protoName(cc *clientConfig) string {
	if len(cc.awgInts) > 0 || len(cc.awgHeaders) > 0 {
		return "awg"
	}
	return "wg"
}

// applyAWG maps the parsed AmneziaWG fields onto the wgtypes config. All
// values pass through as rendered; the device side validates them.
func applyAWG(cfg *wgtypes.Config, cc *clientConfig) {
	setInt := func(dst **int, name string) {
		if v, ok := cc.awgInts[name]; ok {
			*dst = &v
		}
	}
	setInt(&cfg.Jc, "jc")
	setInt(&cfg.Jmin, "jmin")
	setInt(&cfg.Jmax, "jmax")
	setInt(&cfg.S1, "s1")
	setInt(&cfg.S2, "s2")
	setStr := func(dst **string, name string) {
		if v, ok := cc.awgHeaders[name]; ok {
			*dst = &v
		}
	}
	setStr(&cfg.H1, "h1")
	setStr(&cfg.H2, "h2")
	setStr(&cfg.H3, "h3")
	setStr(&cfg.H4, "h4")
}

// parseConfig reads a wg-quick-style INI: "[Interface]" and "[Peer]"
// sections, "Key = Value" lines, '#' and ';' comments.
func parseConfig(text string) (*clientConfig, error) {
	cc := &clientConfig{
		awgInts:    map[string]int{},
		awgHeaders: map[string]string{},
	}
	section := ""
	for n, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: %q is not a key=value pair", n+1, line)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				cc.privateKey = value
			case "address":
				// wg-quick allows a comma-separated list; the MPLink
				// configurator renders exactly one client address.
				cc.address = strings.TrimSpace(strings.Split(value, ",")[0])
			case "jc", "jmin", "jmax", "s1", "s2":
				v, err := strconv.Atoi(value)
				if err != nil {
					return nil, fmt.Errorf("line %d: %s: %w", n+1, key, err)
				}
				cc.awgInts[key] = v
			case "h1", "h2", "h3", "h4":
				cc.awgHeaders[key] = value
			}
		case "peer":
			switch key {
			case "publickey":
				cc.peerKey = value
			case "endpoint":
				cc.endpoint = value
			case "allowedips":
				for _, s := range strings.Split(value, ",") {
					if s = strings.TrimSpace(s); s != "" {
						cc.allowedIPs = append(cc.allowedIPs, s)
					}
				}
			case "persistentkeepalive":
				v, err := strconv.Atoi(value)
				if err != nil {
					return nil, fmt.Errorf("line %d: persistentkeepalive: %w", n+1, err)
				}
				cc.keepalive = v
			}
		}
	}
	if cc.privateKey == "" || cc.address == "" || cc.peerKey == "" || cc.endpoint == "" || len(cc.allowedIPs) == 0 {
		return nil, fmt.Errorf("incomplete config: need PrivateKey, Address, Peer PublicKey, Endpoint and AllowedIPs")
	}
	return cc, nil
}
