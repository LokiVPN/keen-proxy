package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testSession = "0123456789abcdef0123456789abcdef"

func luciRequest(method, path, role string) *http.Request {
	r := httptest.NewRequest(method, "http://keenproxy"+path, strings.NewReader("x=1"))
	r.RemoteAddr = "@"
	r.Header.Set(luciRoleHeader, role)
	r.Header.Set(luciUserHeader, "root")
	r.Header.Set(luciSessionHeader, testSession)
	r.Header.Set(luciBaseHeader, "/cgi-bin/luci/admin/services/keenproxy")
	return r
}

// pageProbe records what the page handler saw.
type pageProbe struct {
	role Role
	base string
	key  [32]byte
	hits int
}

func (p *pageProbe) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.role, p.base, p.key = RoleFrom(r.Context()), LuCIBaseFrom(r.Context()), KeeneticSessionKeyFrom(r.Context())
		p.hits++
		w.WriteHeader(http.StatusOK)
	})
}

func TestLuCIRelayGrantsTheRelayedRole(t *testing.T) {
	for _, tc := range []struct {
		name, method, path, role string
		want                     int
		gotRole                  Role
	}{
		{"write reads", "GET", "/routing", "write", http.StatusOK, RoleManage},
		{"write writes", "POST", "/routing", "write", http.StatusOK, RoleManage},
		{"read reads", "GET", "/routing", "read", http.StatusOK, RoleView},
		{"read reads headers", "HEAD", "/routing", "read", http.StatusOK, RoleView},
		{"read cannot write", "POST", "/routing", "read", http.StatusForbidden, RoleDeny},
		{"unknown role", "GET", "/routing", "admin", http.StatusForbidden, RoleDeny},
		{"control API stays closed", "GET", "/api/config", "write", http.StatusForbidden, RoleDeny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newServer()
			probe := &pageProbe{}
			s.Pages = probe.handler()
			w := httptest.NewRecorder()
			s.RelayHandler().ServeHTTP(w, luciRequest(tc.method, tc.path, tc.role))
			if w.Code != tc.want || probe.role != tc.gotRole {
				t.Fatalf("HTTP %d role %v, want %d role %v", w.Code, probe.role, tc.want, tc.gotRole)
			}
			if tc.want == http.StatusOK && probe.base != "/cgi-bin/luci/admin/services/keenproxy" {
				t.Fatalf("LuCI base = %q", probe.base)
			}
		})
	}
}

// A value smuggled through the controller can only add a second header line;
// LuCI never sends one. Any repeat or absence fails closed.
func TestLuCIRelayRefusesRepeatedOrMissingHeaders(t *testing.T) {
	for _, name := range luciHeaders {
		for _, tc := range []struct {
			label string
			edit  func(http.Header)
		}{
			{"repeated", func(h http.Header) { h.Add(name, h.Get(name)) }},
			{"missing", func(h http.Header) { h.Del(name) }},
		} {
			t.Run(name+" "+tc.label, func(t *testing.T) {
				s, _ := newServer()
				probe := &pageProbe{}
				s.Pages = probe.handler()
				r := luciRequest("GET", "/routing", "read")
				tc.edit(r.Header)
				w := httptest.NewRecorder()
				s.RelayHandler().ServeHTTP(w, r)
				if w.Code != http.StatusForbidden || probe.hits != 0 {
					t.Fatalf("HTTP %d, page reached %d times", w.Code, probe.hits)
				}
			})
		}
	}
}

func TestLuCIRelayRejectsUnsafeValues(t *testing.T) {
	for header, values := range map[string][]string{
		luciBaseHeader:    {"", "relative", "/a//b", `/x"onload=1`, "//evil.example/x", "/a/b/"},
		luciUserHeader:    {"", "root admin", strings.Repeat("a", 65), "r\x7foot"},
		luciSessionHeader: {"", "short", "0123456789abcdef0123456789abcdef;", strings.Repeat("a", 129)},
	} {
		for _, value := range values {
			s, _ := newServer()
			s.Pages = (&pageProbe{}).handler()
			r := luciRequest("GET", "/", "write")
			r.Header.Set(header, value)
			w := httptest.NewRecorder()
			s.RelayHandler().ServeHTTP(w, r)
			if w.Code != http.StatusForbidden {
				t.Errorf("%s %q: HTTP %d, want 403", header, value, w.Code)
			}
		}
	}
}

// Relay headers count only on the relay socket: on the TCP listener they
// are refused even from trusted loopback, so they can never widen access.
func TestLuCIRelayHeadersAreRefusedOnTCP(t *testing.T) {
	for _, remote := range []string{local, lan} {
		s, _ := newServer()
		probe := &pageProbe{}
		s.Pages = probe.handler()
		r := luciRequest("GET", "/routing", "write")
		r.RemoteAddr, r.Host = remote, "127.0.0.1:8086"
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusForbidden || probe.hits != 0 {
			t.Fatalf("%s: HTTP %d, page reached %d times", remote, w.Code, probe.hits)
		}
	}
}

func TestLuCISessionsGetDistinctDraftKeys(t *testing.T) {
	var keys [][32]byte
	for _, sid := range []string{testSession, strings.Repeat("b", 32)} {
		s, _ := newServer()
		probe := &pageProbe{}
		s.Pages = probe.handler()
		r := luciRequest("GET", "/", "write")
		r.Header.Set(luciSessionHeader, sid)
		s.RelayHandler().ServeHTTP(httptest.NewRecorder(), r)
		keys = append(keys, probe.key)
	}
	if keys[0] == keys[1] || keys[0] == ([32]byte{}) {
		t.Fatalf("draft keys = %x", keys)
	}
}
