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
	"sync"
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
// look-alike listener from receiving LuCI requests.
//
// The listener owns the path for its whole life through an exclusive lock on
// relay.lock beside the socket. A second daemon is refused instead of taking
// the path over; a socket left by a crashed owner is replaced. Closing removes
// the socket only while the path still names the socket it created.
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
	lock, err := os.OpenFile(filepath.Join(dir, relayLockName), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("another process serves the LuCI relay at %s", path)
		}
		return nil, err
	}
	ln, err := listenUnderLock(path)
	if err != nil {
		lock.Close()
		return nil, err
	}
	ln.lock = lock
	return ln, nil
}

// relayLockName is the lock the OpenWrt service also takes before it
// removes a leftover socket.
const relayLockName = "relay.lock"

// listenUnderLock replaces a stale socket and listens; the caller holds the
// lock, so no live owner can be using the path.
func listenUnderLock(path string) (*relayListener, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode().Type() != fs.ModeSocket {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(false)
	info, err := os.Lstat(path)
	if err == nil {
		err = os.Chmod(path, 0o600)
	}
	if err != nil {
		ln.Close()
		os.Remove(path)
		return nil, err
	}
	return &relayListener{UnixListener: ln, path: path, socket: info}, nil
}

// relayListener releases the relay path on Close: it removes the socket if
// the path still names the one it created, then drops the lock.
type relayListener struct {
	*net.UnixListener
	path   string
	socket fs.FileInfo
	lock   *os.File
	once   sync.Once
}

func (l *relayListener) Close() error {
	err := l.UnixListener.Close()
	l.once.Do(func() {
		if info, statErr := os.Lstat(l.path); statErr == nil && os.SameFile(info, l.socket) {
			os.Remove(l.path)
		}
		if l.lock != nil {
			l.lock.Close()
		}
	})
	return err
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
