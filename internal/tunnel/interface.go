// Package tunnel defines the TunnelDriver abstraction used by MPLink to
// control WireGuard/AmneziaWG tunnel devices.
package tunnel

import (
	"net"
	"time"
)

// Peer describes a remote mesh node endpoint.
type Peer struct {
	PublicKey string
	// Endpoint is the peer's UDP address as "host:port"; empty when unknown
	// (e.g. the peer is behind NAT and only dials out).
	Endpoint  string
	AllowedIP net.IPNet
	// Telemetry reported by the kernel (Sprint 9 diagnostics).
	LastHandshake time.Time
	ReceiveBytes  int64
	TransmitBytes int64
}

// Status describes the state of a local tunnel interface.
type Status struct {
	Name       string
	Up         bool
	ListenPort int
	Peers      []Peer
}

// TunnelDriver manages the lifecycle of tunnel devices and peers.
type TunnelDriver interface {
	CreateDevice(name string) error
	// AssignAddress sets the tunnel IP prefix (e.g. 10.0.0.1/24) on the device.
	AssignAddress(name string, prefix net.IPNet) error
	ConfigurePeer(name string, peer Peer) error
	// RemovePeer deletes the peer with the given public key from the device.
	// Removing an absent peer is not an error.
	RemovePeer(name string, publicKey string) error
	DeviceStatus(name string) (Status, error)
	// PublicKey returns the base64-encoded public key of the device.
	PublicKey() string
	// DeleteDevice removes the kernel network interface (with its peers and
	// connected routes) and closes the control client. A missing interface
	// is not an error.
	DeleteDevice(name string) error
	Close(name string) error
}
