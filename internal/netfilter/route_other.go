//go:build !linux

package netfilter

import "errors"

// TProxyRoute is unsupported outside Linux; non-Linux builds support local
// development and tests rather than router operation.
type TProxyRoute struct {
	Mark  uint32
	Table int
	IPv6  bool
	// IPv6Only leaves IPv4 alone (see the Linux definition).
	IPv6Only bool
}

var errNotLinux = errors.New("ip rule/route are only available on Linux")

// Apply rejects policy-route installation outside Linux.
func (TProxyRoute) Apply() error { return errNotLinux }

func (TProxyRoute) ApplyOwned() error { return errNotLinux }

func (TProxyRoute) RemoveOwned(*TProxyRoute) error { return errNotLinux }

// Acquire rejects policy-route acquisition outside Linux.
func (TProxyRoute) Acquire() (func() error, error) { return nil, errNotLinux }

// Present reports that policy routes do not exist outside Linux.
func (TProxyRoute) Present() (bool, error) { return false, errNotLinux }

// Remove reports that Linux policy-route cleanup is unavailable on this platform.
func (TProxyRoute) Remove() error { return errNotLinux }
