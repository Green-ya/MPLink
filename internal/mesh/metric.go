// Package mesh implements the MPLink distance-vector routing engine:
// a Babel-inspired RouteTable with feasibility, EWMA link metrics, split
// horizon advertisement and expiry, exchanged over the tunnel links.
package mesh

// EWMA tracks an exponentially weighted moving average of RTT samples.
// It is not safe for concurrent use.
type EWMA struct {
	alpha float64
	value float64
	set   bool
}

// NewEWMA returns an EWMA with the given smoothing factor (0 < alpha <= 1).
// Values outside the range are clamped.
func NewEWMA(alpha float64) *EWMA {
	if alpha <= 0 {
		alpha = 0.1
	}
	if alpha > 1 {
		alpha = 1
	}
	return &EWMA{alpha: alpha}
}

// Add folds a new sample into the average.
func (e *EWMA) Add(sample float64) {
	if !e.set {
		e.value = sample
		e.set = true
		return
	}
	e.value = e.alpha*sample + (1-e.alpha)*e.value
}

// Value returns the current average and whether any sample was seen.
func (e *EWMA) Value() (float64, bool) {
	return e.value, e.set
}
