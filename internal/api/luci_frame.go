package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Headers set by the luci-app-keenproxy ucode proxy. LuCI has already
// authenticated the browser session and resolved the ACL; the proxy relays
// that result to the daemon over loopback.
const (
	luciSecretHeader  = "X-KeenProxy-LuCI-Secret"
	luciRoleHeader    = "X-KeenProxy-LuCI-Role"
	luciUserHeader    = "X-KeenProxy-LuCI-User"
	luciSessionHeader = "X-KeenProxy-LuCI-Session"
	luciBaseHeader    = "X-KeenProxy-LuCI-Base"
)

// luciBase limits the page prefix to a plain absolute path: the page renderer
// writes it into URLs without further escaping.
var luciBase = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+$`)

// LuCIFrame authenticates requests relayed by the LuCI proxy. The proxy proves
// itself with a random secret that the daemon writes to a root-only file at
// startup; the daemon honours the relayed role only for loopback peers. Plain
// loopback access already manages everything, so the relayed role can only
// narrow it, and a forged or stale secret is refused instead of ignored.
type LuCIFrame struct {
	secret []byte
}

// NewLuCIFrame creates a fresh secret and publishes it at path with mode 0600.
// The file is replaced atomically so the proxy never reads a partial secret.
func NewLuCIFrame(path string) (*LuCIFrame, error) {
	secret := []byte(rand.Text())
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(dir, ".luci-secret-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(secret)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Chmod(f.Name(), 0o600)
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return nil, fmt.Errorf("LuCI proxy secret: %w", err)
	}
	return &LuCIFrame{secret: secret}, nil
}

// relayed reports whether the request claims to come from the LuCI proxy.
func relayed(r *http.Request) bool {
	return r.Header.Get(luciSecretHeader) != "" || r.Header.Get(luciRoleHeader) != ""
}

// verify returns the relayed LuCI identity. The caller has already checked
// that the peer is loopback. The control API stays closed to LuCI users, as
// it is to KeeneticOS sessions.
func (f *LuCIFrame) verify(r *http.Request) verdict {
	if f == nil {
		return verdict{status: http.StatusForbidden, reason: "LuCI integration is not enabled"}
	}
	got := []byte(r.Header.Get(luciSecretHeader))
	if subtle.ConstantTimeCompare(got, f.secret) != 1 {
		return verdict{status: http.StatusForbidden, reason: "LuCI proxy not authenticated"}
	}
	if isAPI(r.URL.Path) {
		return verdict{status: http.StatusForbidden, reason: "local access only"}
	}
	base := r.Header.Get(luciBaseHeader)
	user := r.Header.Get(luciUserHeader)
	sid := r.Header.Get(luciSessionHeader)
	if !luciBase.MatchString(base) || len(user) > 128 || strings.ContainsFunc(user, isControl) || sid == "" {
		return verdict{status: http.StatusForbidden, reason: "LuCI proxy request malformed"}
	}
	caller := account{user: user, sessionKey: sha256.Sum256([]byte("luci\x00" + sid)), luciBase: base}
	switch r.Header.Get(luciRoleHeader) {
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

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }
