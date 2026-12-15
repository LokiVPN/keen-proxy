//go:build !linux

package main

import "errors"

func watchServiceDNS(_, _ string) error {
	return errors.New("requires native OpenWrt root")
}
