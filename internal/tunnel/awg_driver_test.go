package tunnel

import (
	"testing"

	"github.com/advanced-wg/awgctrl-go/wgtypes"
)

func validAWGParams() AWGParams {
	return AWGParams{
		Jc: 3, Jmin: 40, Jmax: 70, S1: 15, S2: 20,
		H1: "123456789", H2: "987654321", H3: "111111111", H4: "222222222",
	}
}

func TestAWGParamsApplyToValid(t *testing.T) {
	p := validAWGParams()
	var cfg wgtypes.Config
	if err := p.applyTo(&cfg); err != nil {
		t.Fatalf("applyTo: %v", err)
	}
	if *cfg.Jc != p.Jc || *cfg.Jmin != p.Jmin || *cfg.Jmax != p.Jmax {
		t.Fatalf("junk params mismatch: %+v", cfg)
	}
	if *cfg.S1 != p.S1 || *cfg.S2 != p.S2 {
		t.Fatalf("padding params mismatch: %+v", cfg)
	}
	if *cfg.H1 != p.H1 || *cfg.H2 != p.H2 || *cfg.H3 != p.H3 || *cfg.H4 != p.H4 {
		t.Fatalf("magic headers mismatch: %+v", cfg)
	}
}

func TestAWGParamsApplyToInvalid(t *testing.T) {
	cases := map[string]func(*AWGParams){
		"jc too big":     func(p *AWGParams) { p.Jc = 999 },
		"jc negative":    func(p *AWGParams) { p.Jc = -1 },
		"jmin too big":   func(p *AWGParams) { p.Jmin = 1281 },
		"jmin > jmax":    func(p *AWGParams) { p.Jmin, p.Jmax = 100, 50 },
		"s1 too big":     func(p *AWGParams) { p.S1 = 65535 },
		"h bad range":    func(p *AWGParams) { p.H1 = "200-100" },
		"h not a number": func(p *AWGParams) { p.H2 = "abc" },
		"h overlap":      func(p *AWGParams) { p.H4 = p.H1 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := validAWGParams()
			mutate(&p)
			var cfg wgtypes.Config
			if err := p.applyTo(&cfg); err == nil {
				t.Fatalf("applyTo(%+v) succeeded, want error", p)
			}
		})
	}
}

// TestAWGDriverImplementsInterface is a compile-time check that AWGDriver
// satisfies TunnelDriver.
func TestAWGDriverImplementsInterface(t *testing.T) {
	var _ TunnelDriver = (*AWGDriver)(nil)
}
