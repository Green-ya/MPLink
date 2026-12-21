package tunnel

import (
	"github.com/advanced-wg/awgctrl-go/wgtypes"
	"github.com/vishvananda/netlink"
)

// WGDriver implements TunnelDriver backed by a WireGuard kernel device.
type WGDriver struct {
	*driver
}

// NewWGDriver creates a WGDriver with a freshly generated device key and the
// given UDP listen port.
func NewWGDriver(listenPort int) (*WGDriver, error) {
	base, err := newDriver(listenPort)
	if err != nil {
		return nil, err
	}
	return &WGDriver{driver: base}, nil
}

// NewWGDriverWithKey creates a WGDriver around an existing device key, so a
// persisted link device keeps its public key across restarts.
func NewWGDriverWithKey(listenPort int, key wgtypes.Key) (*WGDriver, error) {
	base, err := newDriverWithKey(listenPort, key)
	if err != nil {
		return nil, err
	}
	return &WGDriver{driver: base}, nil
}

// CreateDevice creates the WireGuard interface via netlink, brings it up, and
// installs the device private key and listen port. Requires the kernel module
// (`modprobe wireguard`) and CAP_NET_ADMIN.
func (d *WGDriver) CreateDevice(name string) error {
	link := &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: name}}
	return d.createDevice(name, link, d.baseConfig())
}
