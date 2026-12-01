package netfilter

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func ownedByRoot(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

// LoadTProxyModule loads the firmware TPROXY module and its dependencies
// from /lib/modules/<release>. Paths are fixed; nothing comes from callers.
func LoadTProxyModule() error {
	dir, ok := firmwareModuleDir(os.ReadFile)
	if !ok || firmwareModule(dir, "xt_TPROXY") == "" {
		return ErrNoTProxyModule
	}
	loaded, _ := os.ReadFile(kernelModules)
	for _, name := range tproxyModules {
		path := firmwareModule(dir, name)
		if path == "" || moduleListed(loaded, name) {
			continue
		}
		f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		err = unix.FinitModule(int(f.Fd()), "", 0)
		f.Close()
		if err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("load %s: %w", name, err)
		}
	}
	return nil
}
