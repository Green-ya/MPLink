package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"

	wgctrl "github.com/advanced-wg/awgctrl-go"
	"github.com/advanced-wg/awgctrl-go/wgtypes"
	"github.com/vishvananda/netlink"
)

// ErrResolveEndpoint marks a peer endpoint that could not be resolved to a
// UDP address (e.g. a NATed peer behind Docker DNS). Callers may fall back
// to an endpoint-less peer that waits for the remote side to dial in.
var ErrResolveEndpoint = errors.New("tunnel: resolve peer endpoint")

// driver holds the state and behavior shared by WGDriver and AWGDriver:
// the wgctrl client, the device key and the UDP listen port.
type driver struct {
	client     *wgctrl.Client
	key        wgtypes.Key
	listenPort int
	// adv marks peers as AmneziaWG advanced-security peers. The AWGDriver
	// sets it: the kernel only applies the device obfuscation parameters
	// (junk, padding, magic headers) to peers with advanced security on,
	// and drops plain WireGuard packets when custom magic headers are set.
	adv bool
}

// newDriver creates the wgctrl client and generates a fresh device key.
func newDriver(listenPort int) (*driver, error) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("tunnel: generate device key: %w", err)
	}
	return newDriverWithKey(listenPort, key)
}

// newDriverWithKey creates the wgctrl client around an existing device key,
// so persisted link devices keep their identity across restarts.
func newDriverWithKey(listenPort int, key wgtypes.Key) (*driver, error) {
	client, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("tunnel: create wgctrl client: %w", err)
	}
	return &driver{client: client, key: key, listenPort: listenPort}, nil
}

// PublicKey returns the base64-encoded public key of the device.
func (d *driver) PublicKey() string {
	return d.key.PublicKey().String()
}

// baseConfig returns the device configuration common to all tunnel types.
func (d *driver) baseConfig() wgtypes.Config {
	return wgtypes.Config{
		PrivateKey: &d.key,
		ListenPort: &d.listenPort,
	}
}

// createDevice adds the given link, brings it up and applies cfg.
// Requires the matching kernel module and CAP_NET_ADMIN.
func (d *driver) createDevice(name string, link netlink.Link, cfg wgtypes.Config) error {
	if name == "" {
		return errors.New("tunnel: device name is required")
	}
	if err := netlink.LinkAdd(link); err != nil {
		return fmt.Errorf("tunnel: create device %s: %w", name, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("tunnel: bring up %s: %w", name, err)
	}
	if err := d.client.ConfigureDevice(context.Background(), name, cfg); err != nil {
		return fmt.Errorf("tunnel: configure %s: %w", name, err)
	}
	return nil
}

// AssignAddress sets the tunnel IP prefix on the device via netlink.
func (d *driver) AssignAddress(name string, prefix net.IPNet) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("tunnel: find device %s: %w", name, err)
	}
	if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: &prefix}); err != nil {
		return fmt.Errorf("tunnel: assign address %s to %s: %w", prefix.String(), name, err)
	}
	return nil
}

// ConfigurePeer adds a peer with its AllowedIP (and Endpoint, when set) to
// the device.
func (d *driver) ConfigurePeer(name string, peer Peer) error {
	pubKey, err := wgtypes.ParseKey(peer.PublicKey)
	if err != nil {
		return fmt.Errorf("tunnel: parse peer public key: %w", err)
	}
	peerCfg := wgtypes.PeerConfig{
		PublicKey:        pubKey,
		AllowedIPs:       []net.IPNet{peer.AllowedIP},
		AdvancedSecurity: d.adv,
	}
	if peer.Endpoint != "" {
		addr, err := net.ResolveUDPAddr("udp", peer.Endpoint)
		if err != nil {
			return fmt.Errorf("%w %q: %w", ErrResolveEndpoint, peer.Endpoint, err)
		}
		peerCfg.Endpoint = addr
	}
	cfg := wgtypes.Config{Peers: []wgtypes.PeerConfig{peerCfg}}
	return d.client.ConfigureDevice(context.Background(), name, cfg)
}

// RemovePeer deletes the peer with the given public key from the device.
// Removing an absent peer is not an error.
func (d *driver) RemovePeer(name string, publicKey string) error {
	pubKey, err := wgtypes.ParseKey(publicKey)
	if err != nil {
		return fmt.Errorf("tunnel: parse peer public key: %w", err)
	}
	cfg := wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: pubKey, Remove: true}}}
	return d.client.ConfigureDevice(context.Background(), name, cfg)
}

// DeviceStatus returns the current device and peer status.
func (d *driver) DeviceStatus(name string) (Status, error) {
	dev, err := d.client.Device(context.Background(), name)
	if err != nil {
		return Status{Name: name}, err
	}
	status := Status{Name: name, Up: true, ListenPort: dev.ListenPort}
	for _, p := range dev.Peers {
		if len(p.AllowedIPs) == 0 {
			continue
		}
		peer := Peer{
			PublicKey:     p.PublicKey.String(),
			AllowedIP:     p.AllowedIPs[0],
			LastHandshake: p.LastHandshakeTime,
			ReceiveBytes:  p.ReceiveBytes,
			TransmitBytes: p.TransmitBytes,
		}
		if p.Endpoint != nil {
			peer.Endpoint = p.Endpoint.String()
		}
		status.Peers = append(status.Peers, peer)
	}
	return status, nil
}

// DeleteDevice removes the kernel network interface (with its peers and
// connected routes) and releases the client resources. Deleting an absent
// interface is not an error.
func (d *driver) DeleteDevice(name string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if !errors.As(err, &notFound) {
			return fmt.Errorf("tunnel: find device %s: %w", name, err)
		}
	} else if err := netlink.LinkDel(link); err != nil {
		return fmt.Errorf("tunnel: delete device %s: %w", name, err)
	}
	return d.client.Close()
}

// Close releases the underlying client resources.
func (d *driver) Close(name string) error {
	return d.client.Close()
}
