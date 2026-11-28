package ui

import (
	"fmt"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/stats"
)

// rulesWarning tells that provider categories lack their data and where
// their traffic goes meanwhile. Source names the subscription whose refresh
// downloads the missing files again.
type rulesWarning struct {
	Title, Body, Source string
	// Retry form: the page's revision, the page to return to and labels.
	Rev, Next, Retry string
	ViewOnly         bool
}

// missingDataReasons are the fixed reasons meaning a category's data did not
// reach the router, unlike a category the provider's own file lacks.
var missingDataReasons = map[string]bool{
	"provider data not loaded":                  true,
	"geosite file could not be downloaded":      true,
	"geoip file could not be downloaded":        true,
	"geosite file could not be read":            true,
	"geoip file could not be read":              true,
	"geosite data exceeds the extraction limit": true,
	"geoip data exceeds the extraction limit":   true,
	"geosite file is larger than 16 MiB":        true,
	"geoip file is larger than 16 MiB":          true,
}

// providerRulesWarning returns the warning for the applied provider rules of
// the home network, or nil when every enabled category has its data.
func providerRulesWarning(cfg *model.Config, rules RoutingRules, subs []AppliedSubscription, connections map[string]ConnectionStatus, text map[string]string) *rulesWarning {
	settings, network := cfg.ActiveProviderRules(), cfg.HomeNetwork()
	if settings == nil || network == nil || network.Mode != model.ModeSplit || rules.Source != settings.Source {
		return nil
	}
	disabled := settings.DisabledRuleKeys()
	missing := 0
	for _, rule := range rules.Rules {
		if missingDataReasons[rule.Unavailable] && !disabled[rule.Key] && !rule.private() {
			missing++
		}
	}
	if missing == 0 {
		return nil
	}
	titles := subscriptionTitlesFor(cfg, subs)
	body := fmt.Sprintf(text["rules_missing_body"], missing, text[remainingRouteKey(network, rules, connections)])
	if retry := appliedSubscriptionFor(subs, settings.Source).RulesRetry; !retry.IsZero() {
		body += " " + fmt.Sprintf(text["rules_missing_next"], overviewTimestamp(retry, text))
	}
	return &rulesWarning{
		Title:   fmt.Sprintf(text["rules_missing_title"], titles.label(settings.Source, text)),
		Body:    body,
		Source:  settings.Source,
		Rev:     Revision(cfg),
		Retry:  text["rules_retry"],
	}
}

// remainingRouteKey names where split traffic that matches no available rule
// goes: the network default, the provider profile's choice, or the main
// connection's class.
func remainingRouteKey(network *model.Network, rules RoutingRules, connections map[string]ConnectionStatus) string {
	switch network.Default {
	case "", model.TargetDirect:
		return "routing_rest_direct"
	case model.DefaultProfile:
		if rules.HasProfile && !rules.GlobalProxy {
			return "routing_rest_direct"
		}
	}
	switch connections[network.Target].Class {
	case stats.TargetDirect:
		return "routing_rest_direct"
	case stats.TargetBlock:
		return "routing_rest_blocked"
	}
	return "routing_rest_vpn"
}
