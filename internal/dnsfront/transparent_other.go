//go:build !linux

package dnsfront

import (
	"net"
	"syscall"
)

// transparent is a no-op outside Linux, which has no TPROXY.
func transparent(string, string, syscall.RawConn) error { return nil }

// tproxyPacketConn returns c unchanged outside Linux.
func tproxyPacketConn(c net.PacketConn) net.PacketConn { return c }
