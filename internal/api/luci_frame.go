package api

import (
	"context"
	"crypto/sha256"
	"net/http"
	"regexp"
)

// Headers set by the luci-app-keenproxy ucode controller. LuCI has already
// authenticated the browser and resolved the ACL; the controller relays that
// result over the relay socket.
const (
	luciRoleHeader    = "X-KeenProxy-LuCI-Role"
	luciUserHeader    = "X-KeenProxy-LuCI-User"
	luciSessionHeader = "X-KeenProxy-LuCI-Session"
	luciBaseHeader    = "X-KeenProxy-LuCI-Base"
)

var luciHeaders = []string{luciRoleHeader, luciUserHeader, luciSessionHeader, luciBaseHeader}

var (
	// luciBase limits the page prefix to a plain absolute path: the page
	// renderer writes it into URLs without further escaping.
	luciBase = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+$`)
	// luciUser and luciSession admit what LuCI produces (rpcd user names and
	// hex session tokens) and nothing that could split or extend a header.
	luciUser    = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	luciSession = regexp.MustCompile(`^[A-Za-z0-9]{16,128}$`)
)

type relayKey struct{}

// RelayHandler serves the LuCI relay socket. The socket lives in a private
// root directory, so only root processes (uhttpd running LuCI) reach it, and
// requests on it carry the role LuCI resolved. The same headers on the TCP
// listener are refused, so the relay never widens TCP access.
func (s *Server) RelayHandler() http.Handler {
	inner := s.authorize(s.dispatch())
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), relayKey{}, true)))
	})
}

func onRelay(r *http.Request) bool {
	relay, _ := r.Context().Value(relayKey{}).(bool)
	return relay
}

// carriesRelayHeaders reports whether a request names any LuCI relay header.
func carriesRelayHeaders(r *http.Request) bool {
	for _, name := range luciHeaders {
		if len(r.Header.Values(name)) > 0 {
			return true
		}
	}
	return false
}

// relayValue returns the single value of a relay header. A missing or
// repeated header is malformed: a second value can only come from a value
// smuggled through the controller, never from LuCI itself.
func relayValue(r *http.Request, name string) (string, bool) {
	values := r.Header.Values(name)
	if len(values) != 1 {
		return "", false
	}
	return values[0], true
}

// luciVerdict returns the relayed LuCI identity for a request that arrived on
// the relay socket. The control API stays closed to LuCI users, as it is to
// KeeneticOS sessions.
func luciVerdict(r *http.Request) verdict {
	if isAPI(r.URL.Path) {
		return verdict{status: http.StatusForbidden, reason: "local access only"}
	}
	role, okRole := relayValue(r, luciRoleHeader)
	user, okUser := relayValue(r, luciUserHeader)
	session, okSession := relayValue(r, luciSessionHeader)
	base, okBase := relayValue(r, luciBaseHeader)
	if !okRole || !okUser || !okSession || !okBase || !luciBase.MatchString(base) ||
		!luciUser.MatchString(user) || !luciSession.MatchString(session) {
		return verdict{status: http.StatusForbidden, reason: "LuCI relay request malformed"}
	}
	caller := account{user: user, sessionKey: sha256.Sum256([]byte("luci\x00" + session)), luciBase: base}
	switch role {
	case "write":
		caller.role = RoleManage
	case "read":
		caller.role = RoleView
	default:
		return verdict{status: http.StatusForbidden, reason: "LuCI access denied"}
	}
	if caller.role != RoleManage && r.Method != http.MethodGet && r.Method != http.MethodHead {
		return verdict{status: http.StatusForbidden, reason: "LuCI write access denied", account: caller}
	}
	return verdict{account: caller, status: http.StatusOK}
}
