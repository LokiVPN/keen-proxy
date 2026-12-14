package daemon

import (
	"net/netip"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// CheckAddress reports how the applied configuration routes host, a domain
// name or an IP address, from source (see compile.CheckAddress). Country and
// category groups use the loaded IP databases.
func (d *Daemon) CheckAddress(source netip.Addr, host string) compile.AddressCheck {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg == nil {
		return compile.AddressCheck{Mode: model.ModeOff}
	}
	in := compile.Input{
		Config: d.cfg, Neighbors: d.neighbors,
		ProviderRules: d.providerRulesLocked(), Subscriptions: d.subscriptionCompileInputLocked(),
	}
	return compile.CheckAddress(in, source, host, d.addressCodesLocked)
}

// addressCodesLocked returns the country code and category labels the
// loaded databases give addr.
func (d *Daemon) addressCodesLocked(addr netip.Addr) []string {
	var codes []string
	if d.geo.set != nil {
		if cc, _ := d.geo.set.Country(addr); cc != "" {
			codes = append(codes, cc)
		}
	}
	if d.geo.cats != nil {
		codes = append(codes, d.geo.cats.Labels(addr)...)
	}
	return codes
}
