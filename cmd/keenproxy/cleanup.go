package main

import (
	"context"
	"fmt"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// cleanupInterception removes what a daemon killed without its own shutdown
// leaves behind: owned chains and recorded policy routes. Never infer route
// ownership from YAML, which may describe a different generation.
func cleanupInterception(configPath string, fw *netfilter.Firewall) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// The TPROXY plan's jumps include every jump REDIRECT uses. IPv6 is
	// cleaned whenever ip6tables and kernel IPv6 exist, whatever the setting:
	// the dead daemon may have run with another one.
	if err := fw.Remove(ctx, netfilter.Plan{Mode: model.InterceptTProxy, IPv6: true}); err != nil {
		return fmt.Errorf("cleanup: firewall: %w", err)
	}
	if err := netfilter.CleanTrackedRoutes(netfilter.RouteStatePath(configPath), nil); err != nil {
		return fmt.Errorf("cleanup: policy route: %w", err)
	}
	return netfilter.ClearOwnedState(netfilter.ApplyScopePath(configPath))
}
