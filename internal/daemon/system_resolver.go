package daemon

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
)

// SystemResolverStats counts exchanges with the system resolver (KeeneticOS
// ndnproxy or the OpenWrt resolver) since start, so the share of failures can
// be judged instead of only the number of warnings.
type SystemResolverStats struct {
	Queries  uint64 `json:"queries"`
	Timeouts uint64 `json:"timeouts"`
	// Failures are errors other than timeouts, such as a refused port.
	Failures uint64 `json:"failures"`
}

// systemResolverCounters is written from DNS goroutines without d.mu.
type systemResolverCounters struct {
	queries, timeouts, failures atomic.Uint64
}

func (c *systemResolverCounters) record(err error) {
	c.queries.Add(1)
	var netErr net.Error
	switch {
	case err == nil:
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout():
		c.timeouts.Add(1)
	default:
		c.failures.Add(1)
	}
}

func (c *systemResolverCounters) stats() SystemResolverStats {
	return SystemResolverStats{Queries: c.queries.Load(), Timeouts: c.timeouts.Load(), Failures: c.failures.Load()}
}
