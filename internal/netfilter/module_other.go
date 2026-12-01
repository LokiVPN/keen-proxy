//go:build !linux

package netfilter

import "os"

func ownedByRoot(os.FileInfo) bool { return false }

// LoadTProxyModule is unsupported outside Linux.
func LoadTProxyModule() error { return ErrNoTProxyModule }
