package main

import "os"

// ndmCoreSocket exists only on a KeeneticOS system running NDM.
const ndmCoreSocket = "/var/run/ndm.core.socket"

func isKeenetic() bool {
	_, err := os.Stat(ndmCoreSocket)
	return err == nil
}

// isOpenWrt reports a native OpenWrt system, where IPv6 interception is on
// by default. KeeneticOS has no /etc/openwrt_release.
func isOpenWrt() bool {
	_, err := os.Stat("/etc/openwrt_release")
	return err == nil
}

// keeneticOrigin chooses the local KeeneticOS HTTP origin for browser sign-in.
// An explicit flag wins and "off" disables sign-in. Otherwise a Keenetic system
// derives the origin from lanAddress, the address -url prints, and any other
// system gets "" (browsers are refused, loopback keeps working). An error
// means Keenetic sign-in is wanted but the address cannot be determined.
func keeneticOrigin(flagValue, lanInterface string, isKeenetic func() bool, lookup ifaceLookup) (string, error) {
	switch flagValue {
	case "off":
		return "", nil
	case "":
	default:
		return flagValue, nil
	}
	if !isKeenetic() {
		return "", nil
	}
	addr, err := lanAddress(lanInterface, lookup)
	if err != nil {
		return "", err
	}
	return "http://" + addr.String(), nil
}
