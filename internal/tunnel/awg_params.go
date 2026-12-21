package tunnel

import (
	"fmt"

	"github.com/advanced-wg/awgctrl-go/wgtypes"
)

// GenerateAWGParams builds a randomized, valid AmneziaWG obfuscation set
// using the awgctrl-go generator (junk counts, paddings, magic headers).
func GenerateAWGParams() (AWGParams, error) {
	var cfg wgtypes.Config
	cfg.GenerateAmneziaParams()
	params := AWGParams{}
	dst := []*int{&params.Jc, &params.Jmin, &params.Jmax, &params.S1, &params.S2}
	src := []*int{cfg.Jc, cfg.Jmin, cfg.Jmax, cfg.S1, cfg.S2}
	for i := range dst {
		if src[i] == nil {
			return params, fmt.Errorf("generator left field %d unset", i)
		}
		*dst[i] = *src[i]
	}
	hdst := []*string{&params.H1, &params.H2, &params.H3, &params.H4}
	hsrc := []*string{cfg.H1, cfg.H2, cfg.H3, cfg.H4}
	for i := range hdst {
		if hsrc[i] == nil {
			return params, fmt.Errorf("generator left header H%d unset", i+1)
		}
		*hdst[i] = *hsrc[i]
	}
	return params, nil
}
