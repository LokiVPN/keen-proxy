package ui

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

const routingCheckPath = "/routing/check"

type checkPage struct {
	Query, Source string
	Sources       []connectionOption
	Error         string
	Result        *checkResult
}

type checkResult struct {
	Chip, ChipClass, Title, Detail string
	BadgeClass, Badge, Note        string
	Steps                          []checkRow
	GroupURL                       string
}

type checkRow struct {
	Number                 int
	Name, Entry, Result    string
	ResultClass            string
	Decides, Off, Remained bool
}

// routingCheckGet shows how the applied routing handles a name or address
// from a chosen device or the home network. It changes nothing.
func (p pages) routingCheckGet(w http.ResponseWriter, r *http.Request) {
	if role := p.role(r); role != RoleManage && role != RoleView {
		p.opts.AccessError(w, r, http.StatusForbidden)
		return
	}
	data := p.opts.pageData(r)
	data.SignedIn, data.ViewOnly, data.ActiveTab = true, p.role(r) == RoleView, "/routing"
	data.Title = data.Text["check_title"]
	cfg := p.deps.Config()
	page := &checkPage{Query: strings.TrimSpace(r.URL.Query().Get("q")), Source: r.URL.Query().Get("source")}
	sources, home := checkSources(cfg, p.deps.Devices(), data.Text)
	page.Sources = sources
	if page.Source == "" {
		page.Source = home
	}
	status := http.StatusOK
	if page.Query != "" && cfg != nil {
		source, err := netip.ParseAddr(page.Source)
		if !validCheckHost(page.Query) || err != nil {
			page.Error, status = data.Text["check_invalid"], http.StatusUnprocessableEntity
		} else {
			page.Result = p.checkResult(cfg, p.deps.CheckAddress(source, page.Query), data.Lang)
		}
	}
	data.Check = page
	render(w, r, status, "routing-check", data)
}

// validCheckHost accepts a domain name or an IP address.
func validCheckHost(host string) bool {
	if len(host) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	e, err := model.ParseEntry(host)
	return err == nil && e.Kind == model.EntryDomain && !strings.ContainsAny(host, "*/ ")
}

// checkSources lists the home network and the known devices as check
// sources: the network by its own address, which no device holds.
func checkSources(cfg *model.Config, devices []DiscoveredDevice, text map[string]string) ([]connectionOption, string) {
	var out []connectionOption
	home := ""
	if cfg != nil {
		if n := cfg.HomeNetwork(); n != nil {
			if prefix, err := netip.ParsePrefix(n.CIDR); err == nil {
				home = prefix.Masked().Addr().String()
				out = append(out, connectionOption{Target: home, Label: text["check_home"]})
			}
		}
	}
	for _, d := range devices {
		if d.IP == "" {
			continue
		}
		label := d.IP
		if d.Name != "" {
			label = d.Name + " · " + d.IP
		}
		out = append(out, connectionOption{Target: d.IP, Label: label})
	}
	return out, home
}

func (p pages) checkResult(cfg *model.Config, check AddressCheck, lang string) *checkResult {
	text := translations[lang]
	labels := targetLabels(connectionOptions(cfg, p.deps.Subscriptions(), p.deps.OverviewStatus().Connections, text))
	route := func(target string) (chip, class, detail string) {
		switch target {
		case "":
			return text["group_action_direct"], "", ""
		case model.TargetBlock:
			return text["check_blocked"], "warn", ""
		}
		return text["group_action_vpn"], "ok", labels[target]
	}
	res := &checkResult{}
	res.Chip, res.ChipClass, res.Detail = route(check.Target)
	switch check.Mode {
	case string(model.ModeOff):
		res.Title, res.Note = text["check_off"], text["check_off_hint"]
		return res
	case string(model.ModeFull):
		res.Title = text["check_full"]
		return res
	}
	names := map[string]model.Group{}
	for _, g := range cfg.Groups {
		names[g.ID] = g
	}
	providerNames := map[string]string{}
	for _, rule := range p.deps.ProviderRules().Rules {
		if rule.GroupKey != "" && providerNames[rule.GroupKey] == "" {
			providerNames[rule.GroupKey] = fmt.Sprintf(text["group_provider_name"], rule.label(text))
		}
	}
	decided := false
	for i, step := range check.Steps {
		row := checkRow{Number: i + 1, Entry: step.Entry, Decides: step.Decides, Off: step.Off, Remained: step.Remaining}
		switch {
		case step.Remaining:
			row.Name = text["routing_rest"]
		case step.Provider:
			row.Name = providerNames[step.Group]
			if row.Name == "" {
				row.Name = step.Group
			}
		default:
			g := names[step.Group]
			row.Name = groupDisplayName(g, text)
		}
		chip, _, detail := route(step.Target)
		switch {
		case step.Decides:
			row.Result, row.ResultClass = fmt.Sprintf(text["check_hit"], strings.TrimSpace(chip+" "+detail)), "ok-t"
			decided = true
			if step.Remaining {
				res.Title = text["check_by_rest"]
			} else {
				res.Title = fmt.Sprintf(text["check_by_group"], row.Name)
				if !step.Provider {
					res.BadgeClass, res.Badge, _ = groupMeta(names[step.Group], lang)
					res.GroupURL = groupsPath + "/" + step.Group
				} else {
					res.BadgeClass, res.Badge = "sub", text["group_badge_sub"]
				}
			}
		case step.Off:
			row.Result = text["check_off_group"]
		case decided && step.Remaining:
			row.Result = text["check_unreached"]
		case decided:
			row.Result = text["check_later"]
		}
		res.Steps = append(res.Steps, row)
	}
	if check.Missing > 0 {
		res.Note = fmt.Sprintf(text["check_missing"], check.Missing)
	}
	return res
}
