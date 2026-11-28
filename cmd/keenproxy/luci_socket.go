package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// serveLuCIRelay serves LuCI pages on the relay socket at path until the
// returned server shuts down. An empty path disables LuCI; a socket that
// cannot be opened safely leaves LuCI unavailable but the panel running.
func serveLuCIRelay(path string, h http.Handler, log *slog.Logger) *http.Server {
	if path == "" {
		return nil
	}
	ln, err := listenLuCIRelay(path)
	if err != nil {
		log.Error("LuCI pages unavailable; the panel keeps working", "err", err)
		return nil
	}
	// The support archive sets its own longer write deadline.
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute}
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Error("LuCI relay stopped", "err", err)
		}
	}()
	return srv
}

// listenLuCIRelay opens the luci-app-keenproxy relay socket. Its directory
// must be a real directory owned by this process's user and closed to group
// and others, so only that user (root on OpenWrt) can create or reach the
// socket; that is what makes the relayed LuCI role trustworthy and keeps a
// look-alike listener from receiving LuCI requests. A stale socket from a
// crashed run is replaced. Closing the listener removes the socket.
func listenLuCIRelay(path string) (net.Listener, error) {
	dir := filepath.Dir(path)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	if err := ownedDir(filepath.Dir(dir), 0o022); err != nil {
		return nil, err
	}
	if err := ownedDir(dir, 0o077); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode().Type() != fs.ModeSocket {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// ownedDir accepts a directory, not a symbolic link, owned by the current
// user and without any permission bit in deny. The relay directory denies
// group and others everything; its parent must not let them replace it.
func ownedDir(dir string, deny fs.FileMode) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !info.IsDir():
		return fmt.Errorf("%s is not a directory", dir)
	case !ok || int(st.Uid) != os.Geteuid():
		return fmt.Errorf("%s is not owned by the service user", dir)
	case info.Mode().Perm()&deny != 0:
		return fmt.Errorf("%s is open to group or others (mode %v)", dir, info.Mode().Perm())
	}
	return nil
}
