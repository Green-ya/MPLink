// Package pairing encodes and decodes MPLink pairing tokens.
//
// A pairing token is a self-contained string a user copies from one node to
// another to establish a tunnel: "MESH1-" followed by base64url-encoded JSON
// with the fields {v,n,pub,ep,addr,proto,awg,ts}. Encode validates a Token
// before serializing it; Decode parses and validates a token string.
package pairing

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// TokenPrefix marks the beginning of every pairing token string.
const TokenPrefix = "MESH1-"

// Version is the only token format version this package reads and writes.
const Version = 1

// Supported tunnel protocols (Token.Proto).
const (
	// ProtoWG selects a plain WireGuard tunnel.
	ProtoWG = "wg"
	// ProtoAWG selects an AmneziaWG tunnel; Token.AWG must be set.
	ProtoAWG = "awg"
)

// AmneziaWG kernel limits, mirrored from wgtypes.Validate (awgctrl-go) so
// that tokens are rejected before any netlink round trip.
const (
	maxJunkCount = 128
	maxJunkSize  = 1280

	messageInitiationSize = 148
	messageResponseSize   = 92
	maxMessageSize        = 65535

	maxNameLen = 64
)

// AWGParams carries the AmneziaWG obfuscation parameters of a token. The
// field set matches wgtypes.Config (awgctrl-go): Jc/Jmin/Jmax bound the junk
// packets, S1/S2 pad handshake messages, H1-H4 are the magic headers ("N" or
// "N-M", decimal uint32). I1-I5 init packet specs are intentionally not part
// of the pairing token format.
type AWGParams struct {
	Jc   int    `json:"jc"`
	Jmin int    `json:"jmin"`
	Jmax int    `json:"jmax"`
	S1   int    `json:"s1"`
	S2   int    `json:"s2"`
	H1   string `json:"h1"` // Initiation
	H2   string `json:"h2"` // Response
	H3   string `json:"h3"` // Cookie
	H4   string `json:"h4"` // Transport
}

// Token is the decoded content of a pairing token.
type Token struct {
	Version  int        `json:"v"`              // token format version, must be Version
	Name     string     `json:"n"`              // human-readable node name
	NID      string     `json:"nid"`            // stable node ID (identity key); links and mesh key on it
	Link     string     `json:"link,omitempty"` // pairing link ID; empty in legacy single-device tokens
	PubKey   string     `json:"pub"`            // base64 WireGuard public key (32 bytes) of the link device
	Endpoint string     `json:"ep"`             // UDP endpoint as "host:port"
	Address  string     `json:"addr"`           // tunnel IP prefix offered to the peer, e.g. "10.0.0.2/32"
	Proto    string     `json:"proto"`
	AWG      *AWGParams `json:"awg,omitempty"` // required iff Proto == ProtoAWG
	IssuedAt int64      `json:"ts"`            // issuance time, Unix seconds
}

// Encode validates t and returns its pairing token string.
func Encode(t Token) (string, error) {
	if err := t.Validate(); err != nil {
		return "", err
	}
	payload, err := json.Marshal(t)
	if err != nil {
		return "", fmt.Errorf("pairing: marshal token: %w", err)
	}
	return TokenPrefix + base64.RawURLEncoding.EncodeToString(payload), nil
}

// Decode parses a pairing token string and validates its content.
func Decode(s string) (Token, error) {
	body, ok := strings.CutPrefix(s, TokenPrefix)
	if !ok {
		return Token{}, fmt.Errorf("pairing: token must start with %q", TokenPrefix)
	}
	payload, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return Token{}, fmt.Errorf("pairing: decode base64url: %w", err)
	}
	var t Token
	if err := json.Unmarshal(payload, &t); err != nil {
		return Token{}, fmt.Errorf("pairing: decode JSON: %w", err)
	}
	if err := t.Validate(); err != nil {
		return Token{}, err
	}
	return t, nil
}

// Validate checks every token field against the format rules and the
// AmneziaWG kernel limits.
func (t Token) Validate() error {
	if t.Version != Version {
		return fmt.Errorf("pairing: version must be %d, got %d", Version, t.Version)
	}
	if t.Name == "" || len(t.Name) > maxNameLen {
		return fmt.Errorf("pairing: name must be 1-%d chars, got %d", maxNameLen, len(t.Name))
	}
	if t.NID != "" {
		if err := validatePubKey(t.NID); err != nil {
			return fmt.Errorf("pairing: nid: %w", err)
		}
	}
	if len(t.Link) > maxNameLen {
		return fmt.Errorf("pairing: link id must be at most %d chars, got %d", maxNameLen, len(t.Link))
	}
	if err := validatePubKey(t.PubKey); err != nil {
		return err
	}
	if err := validateEndpoint(t.Endpoint); err != nil {
		return err
	}
	if _, err := netip.ParsePrefix(t.Address); err != nil {
		return fmt.Errorf("pairing: addr %q is not a valid CIDR prefix: %w", t.Address, err)
	}
	switch t.Proto {
	case ProtoWG:
		if t.AWG != nil {
			return errors.New("pairing: awg params are only valid with proto=awg")
		}
	case ProtoAWG:
		if t.AWG == nil {
			return errors.New("pairing: proto=awg requires awg params")
		}
		if err := t.AWG.Validate(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("pairing: proto must be %q or %q, got %q", ProtoWG, ProtoAWG, t.Proto)
	}
	if t.IssuedAt <= 0 {
		return fmt.Errorf("pairing: ts must be a positive Unix timestamp, got %d", t.IssuedAt)
	}
	return nil
}

// validatePubKey checks that s is a base64-encoded 32-byte WireGuard key.
func validatePubKey(s string) error {
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return fmt.Errorf("pairing: pub is not valid base64: %w", err)
	}
	if len(key) != 32 {
		return fmt.Errorf("pairing: pub must decode to 32 bytes, got %d", len(key))
	}
	return nil
}

// validateEndpoint checks that s is "host:port" with a non-empty host and a
// port in 1-65535. An empty endpoint is valid: it marks a NATed peer that
// dials out and waits for the remote side to learn its address via roaming.
func validateEndpoint(s string) error {
	if s == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return fmt.Errorf("pairing: ep %q is not host:port: %w", s, err)
	}
	if host == "" {
		return fmt.Errorf("pairing: ep %q has an empty host", s)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("pairing: ep %q has an invalid port %q", s, port)
	}
	return nil
}

// Validate checks the obfuscation parameters against the AmneziaWG kernel
// limits (see wgtypes.Config.Validate in awgctrl-go).
func (p *AWGParams) Validate() error {
	if p.Jc < 0 || p.Jc > maxJunkCount {
		return fmt.Errorf("pairing: awg jc must be 0-%d, got %d", maxJunkCount, p.Jc)
	}
	if p.Jmin < 0 || p.Jmin > maxJunkSize {
		return fmt.Errorf("pairing: awg jmin must be 0-%d, got %d", maxJunkSize, p.Jmin)
	}
	if p.Jmax < 0 || p.Jmax > maxJunkSize {
		return fmt.Errorf("pairing: awg jmax must be 0-%d, got %d", maxJunkSize, p.Jmax)
	}
	if p.Jmax != 0 && p.Jmin > p.Jmax {
		return fmt.Errorf("pairing: awg jmin (%d) must be <= jmax (%d)", p.Jmin, p.Jmax)
	}
	if limit := maxMessageSize - messageInitiationSize; p.S1 < 0 || p.S1 > limit {
		return fmt.Errorf("pairing: awg s1 must be 0-%d, got %d", limit, p.S1)
	}
	if limit := maxMessageSize - messageResponseSize; p.S2 < 0 || p.S2 > limit {
		return fmt.Errorf("pairing: awg s2 must be 0-%d, got %d", limit, p.S2)
	}
	return validateMagicHeaders(p.H1, p.H2, p.H3, p.H4)
}

// validateMagicHeaders parses the four H values and rejects empty values,
// malformed ranges and overlaps, matching the kernel's rules.
func validateMagicHeaders(values ...string) error {
	type hRange struct {
		name       string
		start, end uint64
	}
	var seen []hRange
	for i, v := range values {
		name := fmt.Sprintf("h%d", i+1)
		if v == "" {
			return fmt.Errorf("pairing: awg %s must not be empty", name)
		}
		start, end, err := parseMagicHeader(v)
		if err != nil {
			return fmt.Errorf("pairing: awg %s: %w", name, err)
		}
		for _, o := range seen {
			if start <= o.end && o.start <= end {
				return fmt.Errorf("pairing: awg %s (%q) overlaps %s", name, v, o.name)
			}
		}
		seen = append(seen, hRange{name, start, end})
	}
	return nil
}

// parseMagicHeader parses an H value, "N" or "N-M" with decimal uint32
// numbers and N <= M, the way the AmneziaWG kernel does.
func parseMagicHeader(s string) (start, end uint64, err error) {
	lo, hi, isRange := strings.Cut(s, "-")
	start, err = strconv.ParseUint(lo, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid magic header %q", s)
	}
	end = start
	if isRange {
		if end, err = strconv.ParseUint(hi, 10, 32); err != nil {
			return 0, 0, fmt.Errorf("invalid magic header %q", s)
		}
	}
	if start > end {
		return 0, 0, fmt.Errorf("magic header range %q: start is above end", s)
	}
	return start, end, nil
}
