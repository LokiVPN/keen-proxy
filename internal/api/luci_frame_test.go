package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func luciFixture(t *testing.T) (*Server, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "run", "luci.secret")
	frame, err := NewLuCIFrame(path)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("secret file mode = %v, %v; want 0600", info.Mode().Perm(), err)
	}
	s, _ := newServer()
	s.LuCI = frame
	return s, string(secret)
}

func luciRequest(method, path, secret, role, remote string) *http.Request {
	r := httptest.NewRequest(method, "http://127.0.0.1:8086"+path, strings.NewReader("x=1"))
	r.RemoteAddr = remote
	r.Header.Set(luciSecretHeader, secret)
	r.Header.Set(luciRoleHeader, role)
	r.Header.Set(luciUserHeader, "root")
	r.Header.Set(luciSessionHeader, "0123456789abcdef")
	r.Header.Set(luciBaseHeader, "/cgi-bin/luci/admin/services/keenproxy")
	return r
}

func TestLuCIRelayGrantsTheRelayedRole(t *testing.T) {
	s, secret := luciFixture(t)
	for _, tc := range []struct {
		name, method, path, secret, role, remote string
		want                                     int
		gotRole                                  Role
	}{
		{"write reads", "GET", "/routing", secret, "write", local, http.StatusOK, RoleManage},
		{"write writes", "POST", "/routing", secret, "write", local, http.StatusOK, RoleManage},
		{"read reads", "GET", "/routing", secret, "read", local, http.StatusOK, RoleView},
		{"read cannot write", "POST", "/routing", secret, "read", local, http.StatusForbidden, RoleDeny},
		{"unknown role", "GET", "/routing", secret, "admin", local, http.StatusForbidden, RoleDeny},
		{"wrong secret", "GET", "/routing", "forged", "write", local, http.StatusForbidden, RoleDeny},
		{"missing secret narrows nothing", "GET", "/routing", "", "write", local, http.StatusForbidden, RoleDeny},
		{"control API stays closed", "GET", "/api/config", secret, "write", local, http.StatusForbidden, RoleDeny},
		{"LAN peer is not trusted", "GET", "/routing", secret, "write", lan, http.StatusForbidden, RoleDeny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var role Role
			var base string
			s.Pages = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				role, base = RoleFrom(r.Context()), LuCIBaseFrom(r.Context())
				w.WriteHeader(http.StatusOK)
			})
			role, base = RoleDeny, ""
			w := serve(s, luciRequest(tc.method, tc.path, tc.secret, tc.role, tc.remote))
			if w.Code != tc.want || role != tc.gotRole {
				t.Fatalf("HTTP %d role %v, want %d role %v", w.Code, role, tc.want, tc.gotRole)
			}
			if tc.want == http.StatusOK && base != "/cgi-bin/luci/admin/services/keenproxy" {
				t.Fatalf("LuCI base = %q", base)
			}
		})
	}
}

func TestLuCIRelayIsRefusedWhenDisabled(t *testing.T) {
	s, _ := newServer()
	s.Pages = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	if w := serve(s, luciRequest("GET", "/", "anything", "write", local)); w.Code != http.StatusForbidden {
		t.Fatalf("HTTP %d, want 403 without a LuCI secret", w.Code)
	}
}

func TestLuCIRelayRejectsUnsafeBase(t *testing.T) {
	s, secret := luciFixture(t)
	s.Pages = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	for _, base := range []string{"", "relative", "/a//b", `/x"onload=1`, "//evil.example/x", "/a/b/"} {
		r := luciRequest("GET", "/", secret, "write", local)
		r.Header.Set(luciBaseHeader, base)
		if w := serve(s, r); w.Code != http.StatusForbidden {
			t.Errorf("base %q: HTTP %d, want 403", base, w.Code)
		}
	}
}

func TestLuCISessionsGetDistinctDraftKeys(t *testing.T) {
	s, secret := luciFixture(t)
	var keys [][32]byte
	s.Pages = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keys = append(keys, KeeneticSessionKeyFrom(r.Context()))
	})
	for _, sid := range []string{"aaaa", "bbbb"} {
		r := luciRequest("GET", "/", secret, "write", local)
		r.Header.Set(luciSessionHeader, sid)
		serve(s, r)
	}
	if len(keys) != 2 || keys[0] == keys[1] || keys[0] == ([32]byte{}) {
		t.Fatalf("draft keys = %x", keys)
	}
}
