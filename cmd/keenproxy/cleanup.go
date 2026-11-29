package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// cleanupInterception removes what a daemon killed without its own shutdown
// leaves behind: entry jumps, owned chains and the TPROXY policy route. The
// configuration only supplies the route mark and table, so a missing or
// broken file falls back to the defaults. It is idempotent and best effort:
// absent objects are fine, and failures are reported to w, not returned, so
// a service stop can run it whenever the daemon process is gone.
func cleanupInterception(configPath string, fw *netfilter.Firewall, w io.Writer) {
	cfg, err := model.Load(configPath)
	if err != nil {
		cfg = &model.Config{}
	}
	cfg.Defaults()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// The TPROXY plan's jumps include every jump REDIRECT uses. IPv6 is
	// cleaned whenever ip6tables and kernel IPv6 exist, whatever the setting:
	// the dead daemon may have run with another one.
	if err := fw.Remove(ctx, netfilter.Plan{Mode: model.InterceptTProxy, IPv6: true}); err != nil {
		fmt.Fprintln(w, "cleanup: firewall:", err)
	}
	route := netfilter.TProxyRoute{Mark: cfg.Intercept.FWMark, Table: cfg.Intercept.RouteTable, IPv6: true}
	if err := route.Remove(); err != nil {
		fmt.Fprintln(w, "cleanup: policy route:", err)
	}
}
