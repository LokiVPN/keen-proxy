package netfilter

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

type nftChain struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
}

type nftRule struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Chain  string `json:"chain"`
	Handle uint64 `json:"handle"`
	Expr   []struct {
		Counter *json.RawMessage `json:"counter"`
		Jump    *struct {
			Target string `json:"target"`
		} `json:"jump"`
	} `json:"expr"`
}

// cleanupJump only recognizes the unconditional hooks installed by KeenProxy.
// An externally added reference to an owned chain makes the batch fail intact.
func (r nftRule) cleanupJump() string {
	if len(r.Expr) == 0 || len(r.Expr) > 2 || len(r.Expr) == 2 && r.Expr[0].Counter == nil {
		return ""
	}
	if jump := r.Expr[len(r.Expr)-1].Jump; jump != nil {
		return jump.Target
	}
	return ""
}

// removeNft closes an explicit OpenWrt cleanup in one kernel transaction
// across both families. Legacy xtables continues through its own backend.
func (f *Firewall) removeNft(ctx context.Context, p Plan) (bool, error) {
	lister, ok := f.Run.(Lister)
	if !ok {
		return false, fmt.Errorf("nft cleanup requires a command lister")
	}
	families := f.planFamilies(p, true)
	native := make(map[string][]Jump, len(families))
	for _, fam := range families {
		version, err := lister.Output(ctx, fam.iptables, "--version")
		if err != nil {
			return false, err
		}
		if !strings.Contains(string(version), "(nf_tables)") {
			continue
		}
		if fam.plan.v6 {
			native["ip6"] = append(append(fam.plan.Jumps(), Block6Jumps...), applyFenceJumps()...)
		} else {
			native["ip"] = append(fam.plan.Jumps(), applyFenceJumps()...)
		}
	}
	if len(native) == 0 {
		return false, nil
	}
	if len(native) != len(families) {
		return true, fmt.Errorf("cannot perform atomic cleanup with mixed nft and legacy backends")
	}
	raw, err := lister.Output(ctx, f.NftCleanup, "-j", "-a", "-t", "list", "ruleset")
	if err != nil {
		return true, err
	}
	var ruleset struct {
		Objects []struct {
			Chain *nftChain `json:"chain"`
			Rule  *nftRule  `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &ruleset); err != nil {
		return true, fmt.Errorf("read nft cleanup inventory: %w", err)
	}
	if ruleset.Objects == nil {
		return true, fmt.Errorf("nft cleanup inventory is missing")
	}
	var cut, flush, drop strings.Builder
	for _, obj := range ruleset.Objects {
		if rule := obj.Rule; rule != nil {
			target := rule.cleanupJump()
			for _, jump := range native[rule.Family] {
				if rule.Table == jump.Table && rule.Chain == jump.From && target == jump.To && rule.Handle != 0 {
					fmt.Fprintf(&cut, "delete rule %s %s %s handle %d\n", rule.Family, jump.Table, jump.From, rule.Handle)
				}
			}
		}
		if chain := obj.Chain; chain != nil && ownedNftChain(*chain, native[chain.Family]) {
			fmt.Fprintf(&flush, "flush chain %s %s %s\n", chain.Family, chain.Table, chain.Name)
			fmt.Fprintf(&drop, "delete chain %s %s %s\n", chain.Family, chain.Table, chain.Name)
		}
	}
	if batch := cut.String() + flush.String() + drop.String(); batch != "" {
		if err := f.Run.Run(ctx, batch, f.NftCleanup, "-f", "-"); err != nil {
			return true, err
		}
	}
	return true, nil
}

func ownedNftChain(chain nftChain, jumps []Jump) bool {
	for _, jump := range jumps {
		if chain.Table == jump.Table && chain.Name == jump.To {
			return true
		}
	}
	return chain.Family == "ip6" && len(jumps) != 0 && chain.Table == "filter" &&
		(chain.Name == chainBlock6DNS || chain.Name == chainBlock6Reject)
}
