//go:build linux

package tunnel

import (
	"os"
	"strconv"
	"strings"
)

// hasCapNetAdmin reports whether the current process holds CAP_NET_ADMIN
// (bit 12) in its effective capability set. Container root without
// --cap-add=NET_ADMIN fails this check, so device tests can skip instead
// of failing with EPERM.
func hasCapNetAdmin() bool {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	const capNetAdminBit = 12
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		v, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")), 16, 64)
		if err != nil {
			return false
		}
		return v&(1<<capNetAdminBit) != 0
	}
	return false
}
