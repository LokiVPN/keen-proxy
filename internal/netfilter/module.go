package netfilter

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
)

// TProxyModule describes the firmware TPROXY kernel module on KeeneticOS,
// where it ships in /lib/modules/<release> but is not always loaded. Other
// platforms report a zero value: their packages load modules.
type TProxyModule struct {
	Present bool `json:"present"` // xt_TPROXY.ko ships with the running firmware
	Loaded  bool `json:"loaded"`
}

// ErrNoTProxyModule means the running firmware has no TPROXY module file.
var ErrNoTProxyModule = errors.New("the firmware has no xt_TPROXY module")

// tproxyModules lists the firmware modules TPROXY needs, dependencies first.
// Kernels before 4.18 have only xt_TPROXY; missing files are built in or absent.
var tproxyModules = []string{"nf_defrag_ipv4", "nf_defrag_ipv6", "nf_tproxy_ipv4", "nf_tproxy_ipv6", "xt_TPROXY"}

// TProxyModuleState reads the firmware module file and /proc/modules.
func TProxyModuleState() TProxyModule {
	dir, ok := firmwareModuleDir(os.ReadFile)
	if !ok {
		return TProxyModule{}
	}
	m := TProxyModule{Present: firmwareModule(dir, "xt_TPROXY") != ""}
	if modules, err := os.ReadFile(kernelModules); err == nil {
		m.Loaded = moduleListed(modules, "xt_TPROXY")
	}
	return m
}

// firmwareModuleDir is /lib/modules/<release> of a KeeneticOS kernel.
func firmwareModuleDir(readFile func(string) ([]byte, error)) (string, bool) {
	release, err := readFile(kernelRelease)
	release = bytes.TrimSpace(release)
	if err != nil || !keeneticRelease.Match(release) {
		return "", false
	}
	return filepath.Join("/lib/modules", string(release)), true
}

// firmwareModule returns the path of a regular module file owned by root and
// writable only by it, or "".
func firmwareModule(dir, name string) string {
	path := filepath.Join(dir, name+".ko")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || !ownedByRoot(info) {
		return ""
	}
	return path
}
