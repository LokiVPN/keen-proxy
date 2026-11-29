package main

import (
	"context"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// shortTempDir keeps socket paths under the 104-byte sun_path limit on macOS.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "kp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLuCIRelaySocketLivesInAPrivateDirectory(t *testing.T) {
	path := filepath.Join(shortTempDir(t), "luci", "relay.sock")
	ln, err := listenLuCIRelay(path)
	if err != nil {
		t.Fatal(err)
	}
	dir, _ := os.Stat(filepath.Dir(path))
	sock, _ := os.Lstat(path)
	if dir.Mode().Perm() != 0o700 || sock.Mode().Type() != fs.ModeSocket || sock.Mode().Perm() != 0o600 {
		t.Fatalf("directory %v, socket %v", dir.Mode(), sock.Mode())
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	ln.Close()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("socket left after close: %v", err)
	}
}

func TestLuCIRelaySocketReplacesOnlyAStaleSocket(t *testing.T) {
	path := filepath.Join(shortTempDir(t), "luci", "relay.sock")
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	// A crashed owner leaves its socket behind and holds no lock.
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	stale.Close()
	ln, err := listenLuCIRelay(path)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	ln.Close()

	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ln, err := listenLuCIRelay(path); err == nil {
		ln.Close()
		t.Fatal("a regular file at the socket path was replaced")
	}
}

// A second daemon must not take over a live relay, and the first one must
// not remove a socket that is no longer its own.
func TestLuCIRelaySocketHasOneOwner(t *testing.T) {
	path := filepath.Join(shortTempDir(t), "luci", "relay.sock")
	first, err := listenLuCIRelay(path)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := listenLuCIRelay(path); err == nil {
		second.Close()
		t.Fatal("a second listener took over a live relay socket")
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("live relay lost its socket: %v", err)
	}
	c.Close()
	first.Close()
	first.Close()

	second, err := listenLuCIRelay(path)
	if err != nil {
		t.Fatalf("relay not available after the owner closed: %v", err)
	}
	defer second.Close()
	// Something else replaces the path; closing must leave it alone.
	os.Remove(path)
	other, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	other.SetUnlinkOnClose(false)
	defer other.Close()
	second.Close()
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("closing removed a socket it did not create: %v", err)
	}
}

func TestLuCIRelaySocketRefusesAnOpenDirectory(t *testing.T) {
	base := shortTempDir(t)
	for _, tc := range []struct {
		name  string
		setup func(dir string) error
	}{
		{"group-readable directory", func(dir string) error { return os.Mkdir(dir, 0o750) }},
		{"symbolic link", func(dir string) error {
			target := filepath.Join(base, "elsewhere")
			if err := os.Mkdir(target, 0o700); err != nil {
				return err
			}
			return os.Symlink(target, dir)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(base, "d"+tc.name[:3])
			if err := tc.setup(dir); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(base, 0o755); err != nil {
				t.Fatal(err)
			}
			if ln, err := listenLuCIRelay(filepath.Join(dir, "relay.sock")); err == nil {
				ln.Close()
				t.Fatal("relay socket opened outside a private directory")
			}
		})
	}
	// A parent that others may write lets them replace the relay directory.
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	os.Chmod(open, 0o777)
	if ln, err := listenLuCIRelay(filepath.Join(open, "luci", "relay.sock")); err == nil {
		ln.Close()
		t.Fatal("relay socket opened under a world-writable parent")
	}
}

// LuCI does not depend on api.listen: an address that cannot be bound leaves
// the relay socket serving pages.
func TestLuCIRelayServesWithoutTheTCPListener(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	path := filepath.Join(shortTempDir(t), "luci", "relay.sock")
	t.Setenv("KEENPROXY_LUCI_SOCKET", path)
	ctx, cancel := context.WithCancel(context.Background())
	listening := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- serveAPI(ctx, &model.Config{API: model.API{Listen: busy.Addr().String()}}, statusDaemon{}, nil,
			slog.New(slog.NewTextHandler(io.Discard, nil)), "", false, false, func(context.Context) { close(listening) })
	}()
	select {
	case <-listening:
	case err := <-done:
		t.Fatalf("serveAPI stopped with the TCP address taken: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("serveAPI did not report readiness")
	}
	client := http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}}
	req, _ := http.NewRequest(http.MethodGet, "http://keenproxy/", nil)
	req.Header.Set("X-KeenProxy-LuCI-Role", "read")
	req.Header.Set("X-KeenProxy-LuCI-User", "root")
	req.Header.Set("X-KeenProxy-LuCI-Session", "0123456789abcdef0123456789abcdef")
	req.Header.Set("X-KeenProxy-LuCI-Base", "/cgi-bin/luci/admin/services/keenproxy")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("relay socket unreachable: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode >= 500 {
		t.Fatalf("relay answered HTTP %d", resp.StatusCode)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("relay socket left after shutdown: %v", err)
	}
}
