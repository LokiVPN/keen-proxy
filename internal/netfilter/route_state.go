// Route state is kept beside the configuration, independent of YAML contents.
package netfilter

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

func RouteStatePath(configPath string) string { return configPath + ".route-state.json" }
func ApplyScopePath(configPath string) string { return configPath + ".apply-scope.json" }

func readOwnedState(path string, dst any) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("ownership state is not a private regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, opened) {
		return fmt.Errorf("ownership state changed while opening")
	}
	decoder := json.NewDecoder(file)
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("unexpected trailing data in ownership state")
	}
	return nil
}

func LoadApplyScope(path string) ([]Plan, error) {
	var plans []Plan
	if err := readOwnedState(path, &plans); err != nil {
		return nil, err
	}
	for _, p := range plans {
		if p.LAN == "" || strings.ContainsAny(p.LAN, " \t\r\n/\\\"") || strings.HasPrefix(p.LAN, "-") {
			return nil, fmt.Errorf("invalid LAN in apply scope")
		}
	}
	return plans, nil
}

func loadRouteState(path string) ([]TProxyRoute, error) {
	var routes []TProxyRoute
	if err := readOwnedState(path, &routes); err != nil {
		return nil, err
	}
	for _, route := range routes {
		if route.Mark == 0 || route.Table < 1 || route.Table > 252 || route.IPv6Only && !route.IPv6 {
			return nil, fmt.Errorf("invalid policy route state")
		}
	}
	return routes, nil
}

// CheckRecordedCleanup preserves both receipts when an earlier IPv6 policy
// cannot be inspected and removed with the current backend.
func (f *Firewall) CheckRecordedCleanup(configPath string) (bool, error) {
	plans, err := LoadApplyScope(ApplyScopePath(configPath))
	if err != nil {
		return false, err
	}
	routes, err := loadRouteState(RouteStatePath(configPath))
	if err != nil {
		return false, err
	}
	ipv6 := slices.ContainsFunc(plans, func(p Plan) bool { return p.IPv6 || p.TProxy6 || p.Block6 != nil }) ||
		slices.ContainsFunc(routes, func(r TProxyRoute) bool { return r.IPv6 })
	if !ipv6 {
		return false, nil
	}
	if !f.IPv6() || !f.kernelIPv6() {
		return true, errors.New("recorded IPv6 interception requires the IPv6 firewall backend for cleanup")
	}
	for _, tool := range []string{f.IP6Tables, f.Restore6} {
		if _, err := exec.LookPath(tool); err != nil {
			return true, fmt.Errorf("recorded IPv6 interception cannot be cleaned up: %w", err)
		}
	}
	return true, nil
}

// ApplyScope records possible firewall ownership. A requested IPv6 block
// still drives diagnostics, but without an IPv6 backend it owns no rules.
func (f *Firewall) ApplyScope(p Plan) Plan {
	if p.Block6 != nil && (!f.IPv6() || !f.kernelIPv6()) {
		p.Block6 = nil
	}
	return p
}

func SaveApplyScope(path string, plans []Plan) error { return writeOwnedState(path, plans) }

func writeOwnedState(path string, state any) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".policy-route-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(state)
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(parent.Sync(), parent.Close())
}

// InstallTrackedRoute records the possible kernel objects before creating
// them. The protocol tag distinguishes our objects from a borrowed route.
func InstallTrackedRoute(path string, route TProxyRoute) error {
	routes, err := loadRouteState(path)
	if err != nil {
		return err
	}
	if !slices.Contains(routes, route) {
		if err := writeOwnedState(path, append(routes, route)); err != nil {
			return err
		}
	}
	return route.ApplyOwned()
}

func RemoveTrackedRoute(path string, route TProxyRoute) error {
	return cleanTrackedRoutes(path, nil, func(candidate TProxyRoute) bool { return candidate == route }, TProxyRoute.RemoveOwned)
}

// CleanTrackedRoutes reconciles interrupted changes. Keep describes the
// current policy, including any local default it shares with a retired mark.
func CleanTrackedRoutes(path string, keep *TProxyRoute) error {
	return cleanTrackedRoutes(path, keep, func(candidate TProxyRoute) bool {
		return keep == nil || candidate != *keep
	}, TProxyRoute.RemoveOwned)
}

func cleanTrackedRoutes(path string, keep *TProxyRoute, remove func(TProxyRoute) bool, removeOwned func(TProxyRoute, *TProxyRoute) error) error {
	routes, err := loadRouteState(path)
	if err != nil {
		return err
	}
	var errs []error
	remaining := slices.DeleteFunc(routes, func(route TProxyRoute) bool {
		if !remove(route) {
			return false
		}
		if err := removeOwned(route, keep); err != nil {
			errs = append(errs, err)
			return false
		}
		return true
	})
	if len(remaining) != len(routes) {
		if len(remaining) == 0 {
			errs = append(errs, ClearOwnedState(path))
		} else {
			errs = append(errs, writeOwnedState(path, remaining))
		}
	}
	return errors.Join(errs...)
}

func ClearOwnedState(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
