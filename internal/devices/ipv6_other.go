//go:build !linux

package devices

import (
	"errors"
	"net/netip"
)

// ReadNeighbors6 is unavailable outside Linux, which routers always run.
func ReadNeighbors6(string) (map[string][]netip.Addr, error) {
	return nil, errors.New("IPv6 neighbors are only available on Linux")
}

// SystemInterfaces is unavailable outside Linux.
func SystemInterfaces() []InterfaceAddrs { return nil }
