package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"testing"
)

func TestSystemResolverCountersSeparateTimeouts(t *testing.T) {
	var c systemResolverCounters
	for _, err := range []error{
		nil, nil,
		fmt.Errorf("read udp: %w", os.ErrDeadlineExceeded),
		context.DeadlineExceeded,
		fmt.Errorf("read udp: %w", syscall.ECONNREFUSED),
		errors.New("bad response"),
	} {
		c.record(err)
	}
	if got, want := c.stats(), (SystemResolverStats{Queries: 6, Timeouts: 2, Failures: 2}); got != want {
		t.Fatalf("stats = %+v, want %+v", got, want)
	}
}
