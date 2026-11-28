package main

import (
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"testing"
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
	stale, err := listenLuCIRelay(path)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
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
