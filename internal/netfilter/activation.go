package netfilter

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

type activationFamily struct {
	family
	jumps   []Jump
	created []Jump
	saved   string
}

// SnapshotActivation records the chains a first activation can change. Its
// undo detaches the attempted entry jumps and restores any preexisting,
// detached chain bodies. The caller must have no running interception plan.
func (f *Firewall) SnapshotActivation(ctx context.Context, p Plan) (func(context.Context) error, error) {
	var snapshots []activationFamily
	capture := func(fam family, jumps, chains []Jump) error {
		snapshot := activationFamily{family: fam, jumps: jumps}
		if err := f.snapshotActivationChains(ctx, &snapshot, chains); err != nil {
			return err
		}
		snapshots = append(snapshots, snapshot)
		return nil
	}
	for _, fam := range f.planFamilies(p, true) {
		jumps := fam.plan.Jumps()
		if err := capture(fam, jumps, jumps); err != nil {
			return nil, err
		}
	}
	if (p.IPv6 || p.Block6 != nil || f.block6On) && f.IPv6() && f.kernelIPv6() {
		chains := make([]Jump, 0, len(block6Chains))
		for _, name := range block6Chains {
			chains = append(chains, Jump{Table: "filter", To: name})
		}
		if err := capture(f.family6(), Block6Jumps, chains); err != nil {
			return nil, err
		}
	}
	before := *f
	return func(ctx context.Context) error {
		var errs []error
		for _, snapshot := range snapshots {
			errs = append(errs, f.undoActivationFamily(ctx, snapshot))
		}
		if err := errors.Join(errs...); err != nil {
			return err
		}
		*f = before
		return nil
	}, nil
}

func (f *Firewall) snapshotActivationChains(ctx context.Context, snapshot *activationFamily, chains []Jump) error {
	lister, lists := f.Run.(Lister)
	if !lists {
		// Run-only adapters cannot replay old rules. Undo only the
		// attempted plan, as with the plan-scoped stop.
		snapshot.created = append(snapshot.created, chains...)
		return nil
	}
	var saved strings.Builder
	for _, table := range []string{"nat", "filter", "mangle"} {
		targets := make(map[string]*strings.Builder)
		for _, chain := range chains {
			if chain.Table == table {
				targets[chain.To] = nil
			}
		}
		if len(targets) == 0 {
			continue
		}
		// Some iptables-nft versions report a missing named chain as
		// "Incompatible with this kernel". List the table to distinguish
		// missing chains from a failed query.
		raw, err := lister.Output(ctx, snapshot.iptables, "-w", "-t", table, "-S")
		if err != nil && !jumpAbsent(err, Jump{Table: table}) {
			return fmt.Errorf("snapshot inactive %s table: %w", table, err)
		}
		for line := range strings.Lines(string(raw)) {
			action, tail, _ := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
			name, _, _ := strings.Cut(tail, " ")
			rules, tracked := targets[name]
			if !tracked {
				continue
			}
			switch action {
			case "-N":
				targets[name] = new(strings.Builder)
			case "-A":
				if rules == nil {
					return fmt.Errorf("missing definition of inactive chain %s/%s", table, name)
				}
				rules.WriteString(line)
			}
		}
		var definitions, rules strings.Builder
		for _, chain := range chains {
			if chain.Table != table {
				continue
			}
			body, tracked := targets[chain.To]
			if !tracked {
				continue
			}
			delete(targets, chain.To)
			if body == nil {
				snapshot.created = append(snapshot.created, chain)
			} else {
				fmt.Fprintf(&definitions, ":%s - [0:0]\n", chain.To)
				rules.WriteString(body.String())
			}
		}
		if definitions.Len() != 0 {
			fmt.Fprintf(&saved, "*%s\n%s%sCOMMIT\n", table, definitions.String(), rules.String())
		}
	}
	snapshot.saved = saved.String()
	return nil
}

func (f *Firewall) undoActivationFamily(ctx context.Context, snapshot activationFamily) error {
	if err := f.detach(ctx, snapshot.family, snapshot.jumps); err != nil {
		return err
	}
	if snapshot.saved != "" {
		if err := f.restore(ctx, snapshot.family, snapshot.saved); err != nil {
			return err
		}
	}
	return f.removeChains(ctx, snapshot.family, snapshot.created)
}
