package wgtypes

import (
	crand "crypto/rand"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"net"
	"time"

	"golang.org/x/crypto/curve25519"
)

// A DeviceType specifies the underlying implementation of a WireGuard device.
type DeviceType int

// Possible DeviceType values.
const (
	Unknown DeviceType = iota
	LinuxKernel
	OpenBSDKernel
	FreeBSDKernel
	WindowsKernel
	Userspace
)

// String returns the string representation of a DeviceType.
func (dt DeviceType) String() string {
	switch dt {
	case LinuxKernel:
		return "Linux kernel"
	case OpenBSDKernel:
		return "OpenBSD kernel"
	case FreeBSDKernel:
		return "FreeBSD kernel"
	case WindowsKernel:
		return "Windows kernel"
	case Userspace:
		return "userspace"
	default:
		return "unknown"
	}
}

// A Device is a WireGuard device.
type Device struct {
	// Name is the name of the device.
	Name string

	// Type specifies the underlying implementation of the device.
	Type DeviceType

	// PrivateKey is the device's private key.
	PrivateKey Key

	// PublicKey is the device's public key, computed from its PrivateKey.
	PublicKey Key

	// ListenPort is the device's network listening port.
	ListenPort int

	// FirewallMark is the device's current firewall mark.
	//
	// The firewall mark can be used in conjunction with firewall software to
	// take action on outgoing WireGuard packets.
	FirewallMark int

	IsAmnezia bool

	// AmneziaWG obfuscation parameters — only populated when IsAmnezia is true.
	// These are read from the kernel via netlink on Device() calls.

	// Jc is the number of junk packets sent before each real handshake.
	Jc int
	// Jmin is the minimum junk packet size in bytes.
	Jmin int
	// Jmax is the maximum junk packet size in bytes (>= Jmin).
	Jmax int

	// S1 is the number of padding bytes prepended to the Initiation packet.
	S1 int
	// S2 is the number of padding bytes prepended to the Response packet.
	S2 int
	// S3 is the number of padding bytes prepended to the Cookie packet.
	S3 int
	// S4 is the number of padding bytes prepended to the Transport packet.
	S4 int

	// H1-H4 are the magic header values (or ranges "min-max") for each packet type.
	H1 string // Initiation
	H2 string // Response
	H3 string // Cookie
	H4 string // Transport

	// I1–I5 are the custom init packet chain (AWG 2.0 only).
	// If I1 is absent, the entire chain is skipped and AWG behaves as 1.0.
	//
	// Each field is a string describing one or more packet segments using tags:
	//
	//   <r N>       — N random bytes
	//   <b 0xHEX>   — literal bytes in hex (e.g. "<b 0xdeadbeef>")
	//   <c>         — 4-byte packet counter (big-endian uint32)
	//   <t>         — 4-byte Unix time in seconds (big-endian uint32)
	//   <rc N>      — N random letters (a-z, A-Z)
	//   <rd N>      — N random decimal digits
	//
	// Multiple tags can be combined: "<r 10><b 0xff><c>"
	// GenerateAmneziaParams() uses "<r N>" for simplicity.
	I1 string
	I2 string
	I3 string
	I4 string
	I5 string

	// Peers is the list of network peers associated with this device.
	Peers []Peer
}

// KeyLen is the expected key length for a WireGuard key.
const KeyLen = 32 // wgh.KeyLen

// A Key is a public, private, or pre-shared secret key.  The Key constructor
// functions in this package can be used to create Keys suitable for each of
// these applications.
type Key [KeyLen]byte

// GenerateKey generates a Key suitable for use as a pre-shared secret key from
// a cryptographically safe source.
//
// The output Key should not be used as a private key; use GeneratePrivateKey
// instead.
func GenerateKey() (Key, error) {
	b := make([]byte, KeyLen)
	if _, err := crand.Read(b); err != nil {
		return Key{}, fmt.Errorf("wgtypes: failed to read random bytes: %w", err)
	}

	return NewKey(b)
}

// GeneratePrivateKey generates a Key suitable for use as a private key from a
// cryptographically safe source.
func GeneratePrivateKey() (Key, error) {
	key, err := GenerateKey()
	if err != nil {
		return Key{}, err
	}

	// Modify random bytes using algorithm described at:
	// https://cr.yp.to/ecdh.html.
	key[0] &= 248
	key[31] &= 127
	key[31] |= 64

	return key, nil
}

// NewKey creates a Key from an existing byte slice.  The byte slice must be
// exactly 32 bytes in length.
func NewKey(b []byte) (Key, error) {
	if len(b) != KeyLen {
		return Key{}, fmt.Errorf("wgtypes: incorrect key size: %d", len(b))
	}

	var k Key
	copy(k[:], b)

	return k, nil
}

// ParseKey parses a Key from a base64-encoded string, as produced by the
// Key.String method.
func ParseKey(s string) (Key, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return Key{}, fmt.Errorf("wgtypes: failed to parse base64-encoded key: %w", err)
	}

	return NewKey(b)
}

// PublicKey computes a public key from the private key k.
//
// PublicKey should only be called when k is a private key.
func (k Key) PublicKey() Key {
	var (
		pub  [KeyLen]byte
		priv = [KeyLen]byte(k)
	)

	// ScalarBaseMult uses the correct base value per https://cr.yp.to/ecdh.html,
	// so no need to specify it.
	curve25519.ScalarBaseMult(&pub, &priv)

	return Key(pub)
}

// String returns the base64-encoded string representation of a Key.
//
// ParseKey can be used to produce a new Key from this string.
func (k Key) String() string {
	return base64.StdEncoding.EncodeToString(k[:])
}

// A Peer is a WireGuard peer to a Device.
type Peer struct {
	// PublicKey is the public key of a peer, computed from its private key.
	//
	// PublicKey is always present in a Peer.
	PublicKey Key

	// PresharedKey is an optional preshared key which may be used as an
	// additional layer of security for peer communications.
	//
	// A zero-value Key means no preshared key is configured.
	PresharedKey Key

	// Endpoint is the most recent source address used for communication by
	// this Peer.
	Endpoint *net.UDPAddr

	// PersistentKeepaliveInterval specifies how often an "empty" packet is sent
	// to a peer to keep a connection alive.
	//
	// A value of 0 indicates that persistent keepalives are disabled.
	PersistentKeepaliveInterval time.Duration

	// LastHandshakeTime indicates the most recent time a handshake was performed
	// with this peer.
	//
	// A zero-value time.Time indicates that no handshake has taken place with
	// this peer.
	LastHandshakeTime time.Time

	// ReceiveBytes indicates the number of bytes received from this peer.
	ReceiveBytes int64

	// TransmitBytes indicates the number of bytes transmitted to this peer.
	TransmitBytes int64

	// AllowedIPs specifies which IPv4 and IPv6 addresses this peer is allowed
	// to communicate on.
	//
	// 0.0.0.0/0 indicates that all IPv4 addresses are allowed, and ::/0
	// indicates that all IPv6 addresses are allowed.
	AllowedIPs []net.IPNet

	// ProtocolVersion specifies which version of the WireGuard protocol is used
	// for this Peer.
	//
	// A value of 0 indicates that the most recent protocol version will be used.
	ProtocolVersion int

	// AdvancedSecurity indicates whether this peer uses AmneziaWG obfuscation.
	// This is read-only — set by the kernel based on the device's advanced_security
	// flag and whether the peer was configured with WGPEER_F_HAS_ADVANCED_SECURITY.
	// A peer that connects with plain WireGuard framing is reported false.
	AdvancedSecurity bool

	// AWGPeerFlagsKnown reports that the kernel module detects the peer's AWG
	// capabilities (the patched fork, on a device with obfuscation). Then
	// AdvancedSecurity=false means a plain WireGuard peer, and FixedHeaders
	// and NoS4 are meaningful. Like AdvancedSecurity, they reflect what the
	// peer sent last, so they are defaults until the first handshake.
	AWGPeerFlagsKnown bool

	// FixedHeaders reports that the peer uses only the H1-H4 range starts
	// (an AmneziaWG 1.0 client). Read-only.
	FixedHeaders bool

	// NoS4 reports that the peer sends transport packets without the S4
	// padding (an AmneziaWG client without S3/S4). Learnt from data packets.
	// Read-only.
	NoS4 bool
}

// A Config is a WireGuard device configuration.
//
// Because the zero value of some Go types may be significant to WireGuard for
// Config fields, pointer types are used for some of these fields. Only
// pointer fields which are not nil will be applied when configuring a device.
type Config struct {
	// PrivateKey specifies a private key configuration, if not nil.
	//
	// A non-nil, zero-value Key will clear the private key.
	PrivateKey *Key

	// ListenPort specifies a device's listening port, if not nil.
	ListenPort *int

	// FirewallMark specifies a device's firewall mark, if not nil.
	//
	// If non-nil and set to 0, the firewall mark will be cleared.
	FirewallMark *int

	// ReplacePeers specifies if the Peers in this configuration should replace
	// the existing peer list, instead of appending them to the existing list.
	ReplacePeers bool

	// Peers specifies a list of peer configurations to apply to a device.
	Peers []PeerConfig

	// --- AmneziaWG Specific Configuration ---
	// All fields are pointers to handle "optional update" semantics.

	// Junk Packet parameters
	Jc   *int // Count
	Jmin *int // Min size
	Jmax *int // Max size

	// Message Padding parameters (bytes)
	S1 *int // Init
	S2 *int // Response
	S3 *int // Cookie
	S4 *int // Transport

	// Message Magic Headers
	// In AmneziaWG 2.0 these should be ranges (e.g., "123456-123999")
	H1 *string // Init
	H2 *string // Response
	H3 *string // Cookie
	H4 *string // Transport

	// Init Packet Magic / Custom Signature (AWG 2.0 only).
	// If I1 is nil, the entire chain is skipped and AWG behaves as 1.0.
	// Each field uses tag syntax — see Device.I1 for full reference.
	// GenerateAmneziaParams() fills all five with "<r N>" (random bytes).
	I1 *string
	I2 *string
	I3 *string
	I4 *string
	I5 *string
}

// GenerateAmneziaParams populates the config with obfuscation values for
// the AWG 3.x kernel module (single u64 magic headers, S1-S4 padding).
//
// MPLink fork template note: the "compact" profile below matches the set
// proven to pass DPI filtering on routes where the original full-size
// padding (S1/S2 up to 63) and large junk packets (64-229 B) were observed
// to be dropped: few small junk packets (10-60 B) front each handshake and
// S1/S2 padding stays compact (10-18 B). Magic headers are the standard
// WireGuard message types (1..4) — with junk fronting the initiation the
// handshake is no longer trivially fingerprintable, and random large u32
// headers were filtered on the same route. See FORK.md.
func (cfg *Config) GenerateAmneziaParams() {
	// ==========================================
	// 1. PRE-SESSION JUNK PACKETS (Jc, Jmin, Jmax)
	// Few, small, app-datagram-like junk packets before each handshake.
	// ==========================================

	cfg.Jc = intPtr(3 + rand.IntN(3)) // 3-5 packets

	cfg.Jmin = intPtr(10 + rand.IntN(16))             // 10-25 bytes
	cfg.Jmax = intPtr(*cfg.Jmin + 15 + rand.IntN(21)) // Jmin+15 .. Jmin+35 (10-60 B total)

	// ==========================================
	// 2. PACKET PADDING (S1, S2, S3, S4)
	// Compact padding: initiation 158-166 B, response 102-110 B.
	// Base standard WG sizes: Init=148, Resp=92, Cookie=64.
	// ==========================================

	for {
		s1 := 10 + rand.IntN(9) // 10-18 bytes
		s2 := 10 + rand.IntN(9) // 10-18 bytes
		s3 := 4 + rand.IntN(11) // 4-14 bytes (cookie; unused by MPLink links)
		s4 := 1 + rand.IntN(8)  // 1-8 bytes (transport; unused by MPLink links)

		// Rule A: All padding values must be unique
		if s1 == s2 || s1 == s3 || s1 == s4 || s2 == s3 || s2 == s4 || s3 == s4 {
			continue
		}

		// Rule B: Resulting control packet sizes (gaps >= 28 B) cannot
		// collide with these small distinct values.
		if s1+148 == s2+92 || s3+64 == s1+148 || s3+64 == s2+92 {
			continue
		}

		cfg.S1, cfg.S2, cfg.S3, cfg.S4 = intPtr(s1), intPtr(s2), intPtr(s3), intPtr(s4)
		break
	}

	// ==========================================
	// 3. MAGIC HEADERS (H1 - H4)
	// Standard WireGuard message types. Random large u32 magic headers
	// (5..2^31) were observed to be filtered on routes where the compact
	// profile passes; uniqueness holds by construction.
	// ==========================================

	cfg.H1 = strPtr("1") // Handshake Initiation
	cfg.H2 = strPtr("2") // Handshake Response
	cfg.H3 = strPtr("3") // Cookie Reply
	cfg.H4 = strPtr("4") // Transport Data

	// I1-I5 custom init-packet chains are an AWG 2.0 concept; the AWG 3.x
	// kernel UAPI has no attributes for them. Leave them nil.
}

// intPtr is a helper to get a pointer to an int generic literal
func intPtr(i int) *int {
	return &i
}

func strPtr(s string) *string {
	return &s
}

// TODO(mdlayher): consider adding ProtocolVersion in PeerConfig.

// A PeerConfig is a WireGuard device peer configuration.
//
// Because the zero value of some Go types may be significant to WireGuard for
// PeerConfig fields, pointer types are used for some of these fields. Only
// pointer fields which are not nil will be applied when configuring a peer.
type PeerConfig struct {
	// PublicKey specifies the public key of this peer.  PublicKey is a
	// mandatory field for all PeerConfigs.
	PublicKey Key

	// Remove specifies if the peer with this public key should be removed
	// from a device's peer list.
	Remove bool

	// UpdateOnly specifies that an operation will only occur on this peer
	// if the peer already exists as part of the interface.
	UpdateOnly bool

	// PresharedKey specifies a peer's preshared key configuration, if not nil.
	//
	// A non-nil, zero-value Key will clear the preshared key.
	PresharedKey *Key

	// Endpoint specifies the endpoint of this peer entry, if not nil.
	Endpoint *net.UDPAddr

	// PersistentKeepaliveInterval specifies the persistent keepalive interval
	// for this peer, if not nil.
	//
	// A non-nil value of 0 will clear the persistent keepalive interval.
	PersistentKeepaliveInterval *time.Duration

	// ReplaceAllowedIPs specifies if the allowed IPs specified in this peer
	// configuration should replace any existing ones, instead of appending them
	// to the allowed IPs list.
	ReplaceAllowedIPs bool

	// AllowedIPs specifies a list of allowed IP addresses in CIDR notation
	// for this peer.
	AllowedIPs []net.IPNet

	// AdvancedSecurity enables AmneziaWG obfuscation for this peer.
	// When true, the kernel sets WGPEER_F_HAS_ADVANCED_SECURITY and
	// WGPEER_A_ADVANCED_SECURITY on the peer. Only effective when the
	// device itself has AWG parameters configured.
	//
	// false means "leave it as it is", not "off" (LIB-04): nothing is sent.
	// To switch obfuscation off for a peer, set DisableAdvancedSecurity.
	// Kernel (netlink) only: the userspace UAPI has no per-peer setting, so
	// amneziawg-go ignores both fields.
	AdvancedSecurity bool

	// DisableAdvancedSecurity switches AmneziaWG obfuscation off for this
	// peer: WGPEER_F_HAS_ADVANCED_SECURITY is sent without
	// WGPEER_A_ADVANCED_SECURITY. Setting it together with AdvancedSecurity
	// is an error (Config.Validate).
	DisableAdvancedSecurity bool
}
