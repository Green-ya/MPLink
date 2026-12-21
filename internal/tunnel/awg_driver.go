package tunnel

import (
	"context"
	"fmt"

	"github.com/advanced-wg/awgctrl-go/wgtypes"
	"github.com/vishvananda/netlink"
)

// awgLinkType is the netlink link type of the AmneziaWG kernel module.
const awgLinkType = "amneziawg"

// AWGParams carries the device-wide AmneziaWG obfuscation parameters. The
// field set and limits match pairing.AWGParams and wgtypes.Config; all H
// values are required and must not overlap.
type AWGParams struct {
	Jc   int
	Jmin int
	Jmax int
	S1   int
	S2   int
	H1   string
	H2   string
	H3   string
	H4   string
}

// applyTo sets the AmneziaWG fields of cfg and validates the whole config
// against the kernel limits.
func (p AWGParams) applyTo(cfg *wgtypes.Config) error {
	cfg.Jc = &p.Jc
	cfg.Jmin = &p.Jmin
	cfg.Jmax = &p.Jmax
	cfg.S1 = &p.S1
	cfg.S2 = &p.S2
	cfg.H1 = &p.H1
	cfg.H2 = &p.H2
	cfg.H3 = &p.H3
	cfg.H4 = &p.H4
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("tunnel: invalid amnezia params: %w", err)
	}
	return nil
}

// AWGParamSetter is implemented by drivers that can reconfigure AmneziaWG
// obfuscation parameters on a live device. Pairing uses it to adopt the
// parameters carried by a token: two AmneziaWG nodes only understand each
// other when their magic headers match.
type AWGParamSetter interface {
	SetAWGParams(name string, params AWGParams) error
}

// AWGDriver implements TunnelDriver backed by an AmneziaWG kernel device.
type AWGDriver struct {
	*driver
	params AWGParams
}

// NewAWGDriver creates an AWGDriver with a freshly generated device key, the
// given UDP listen port and obfuscation parameters. The parameters are
// validated up front, before any netlink round trip.
func NewAWGDriver(listenPort int, params AWGParams) (*AWGDriver, error) {
	base, err := newDriver(listenPort)
	if err != nil {
		return nil, err
	}
	return newAWGDriver(base, params)
}

// NewAWGDriverWithKey creates an AWGDriver around an existing device key, so
// a persisted link device keeps its public key across restarts.
func NewAWGDriverWithKey(listenPort int, key wgtypes.Key, params AWGParams) (*AWGDriver, error) {
	base, err := newDriverWithKey(listenPort, key)
	if err != nil {
		return nil, err
	}
	return newAWGDriver(base, params)
}

func newAWGDriver(base *driver, params AWGParams) (*AWGDriver, error) {
	base.adv = true
	if err := params.applyTo(&wgtypes.Config{}); err != nil {
		base.Close("")
		return nil, err
	}
	return &AWGDriver{driver: base, params: params}, nil
}

// CreateDevice creates the AmneziaWG interface via netlink, brings it up, and
// installs the device key, listen port and obfuscation parameters. Requires
// the `amneziawg` kernel module and CAP_NET_ADMIN.
func (d *AWGDriver) CreateDevice(name string) error {
	cfg := d.baseConfig()
	if err := d.params.applyTo(&cfg); err != nil {
		return err
	}
	link := &netlink.GenericLink{
		LinkAttrs: netlink.LinkAttrs{Name: name},
		LinkType:  awgLinkType,
	}
	return d.createDevice(name, link, cfg)
}

// SetAWGParams replaces the obfuscation parameters on a live device and
// remembers them for future operations.
func (d *AWGDriver) SetAWGParams(name string, params AWGParams) error {
	var cfg wgtypes.Config
	if err := params.applyTo(&cfg); err != nil {
		return err
	}
	if err := d.client.ConfigureDevice(context.Background(), name, cfg); err != nil {
		return fmt.Errorf("tunnel: set amnezia params on %s: %w", name, err)
	}
	d.params = params
	return nil
}
