package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

type maintenanceOwner struct {
	ID        string
	Token     string
	Scope     maintenanceScope
	Local     map[string][]string
	Releasing bool
}

func (owner maintenanceOwner) objects() []nftObject {
	makeObject := func(kind string, fields nftObject) nftObject {
		fields["family"] = "inet"
		if kind == "table" {
			fields["name"] = maintenanceTable
		} else {
			fields["table"] = maintenanceTable
		}
		return nftObject{kind: fields}
	}
	chain := func(name, hook string) nftObject {
		props := nftObject{"name": name}
		if hook != "" {
			props["type"], props["hook"], props["prio"], props["policy"] = "filter", hook, -5, "accept"
		}
		return makeObject("chain", props)
	}
	rule := func(chain string, expr []nftObject) nftObject {
		return makeObject("rule", nftObject{"chain": chain, "expr": append(expr, nftObject{"drop": nil})})
	}
	objects := []nftObject{
		makeObject("table", nftObject{}), chain("owner_"+owner.ID, ""),
		chain("local_guard", "input"), chain("forward_guard", "forward"),
	}
	for _, source := range owner.Scope.Sources {
		family := "ip"
		if source.Addr().Is6() {
			family = "ip6"
		}
		match := []nftObject{
			nftMatch("==", nftObject{"meta": nftObject{"key": "iifname"}}, owner.Scope.LAN),
			nftMatch("==", nftPayload(family, "saddr"), nftPrefix(source)),
		}
		transport := nftMatch("==", nftObject{"meta": nftObject{"key": "l4proto"}}, nftObject{"set": []string{"tcp", "udp"}})
		if len(owner.Local[family]) == 1 {
			objects = append(objects, rule("local_guard", append(match,
				nftMatch("!=", nftPayload(family, "daddr"), owner.Local[family][0]), transport)))
		} else {
			objects = append(objects, rule("local_guard", append(match,
				nftMatch("!=", nftPayload(family, "daddr"), nftObject{"set": owner.Local[family]}), transport)))
		}
		objects = append(objects,
			rule("local_guard", append(match, transport, nftMatch("==", nftPayload("th", "dport"), 53))),
			rule("local_guard", append(match, nftMatch("in", nftObject{"ct": nftObject{"key": "status"}}, "dnat"))),
			rule("forward_guard", match),
		)
	}
	return objects
}

type nftObject map[string]any

func nftMatch(op string, left nftObject, right any) nftObject {
	return nftObject{"match": nftObject{"op": op, "left": left, "right": right}}
}

func nftPayload(protocol, field string) nftObject {
	return nftObject{"payload": nftObject{"protocol": protocol, "field": field}}
}

func nftPrefix(prefix netip.Prefix) any {
	if prefix.IsSingleIP() {
		return prefix.Addr().String()
	}
	return nftObject{"prefix": nftObject{"addr": prefix.Addr().String(), "len": prefix.Bits()}}
}

func (owner maintenanceOwner) batch() ([]byte, error) {
	var commands []nftObject
	for i, object := range owner.objects() {
		action := "add"
		if i == 0 {
			action = "create"
		}
		commands = append(commands, nftObject{action: object})
	}
	return json.Marshal(nftObject{"nftables": commands})
}

// Compare the complete table, ignoring only ordering between independent
// chains and kernel handles. Keep rule order within each chain.
func maintenanceInventory(raw []byte) (map[string][]string, error) {
	var table struct {
		Objects []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		return nil, err
	}
	inventory := make(map[string][]string)
	for _, entry := range table.Objects {
		if len(entry) != 1 {
			return nil, errors.New("unexpected maintenance table inventory")
		}
		for kind, data := range entry {
			if kind == "metainfo" {
				continue
			}
			if kind != "chain" && kind != "rule" && kind != "table" {
				return nil, fmt.Errorf("unexpected %s in maintenance table", kind)
			}
			var attrs map[string]any
			if err := json.Unmarshal(data, &attrs); err != nil {
				return nil, err
			}
			delete(attrs, "handle")
			normalizeNFTSets(attrs)
			key := kind + ":" + fmt.Sprint(attrs["name"])
			if kind == "rule" {
				key = kind + ":" + fmt.Sprint(attrs["chain"])
			}
			encoded, err := json.Marshal(attrs)
			if err != nil {
				return nil, err
			}
			inventory[key] = append(inventory[key], string(encoded))
		}
	}
	return inventory, nil
}

func normalizeNFTSets(v any) {
	switch o := v.(type) {
	case map[string]any:
		for key, value := range o {
			normalizeNFTSets(value)
			if values, ok := value.([]any); key == "set" && ok {
				sort.Slice(values, func(i, j int) bool { return fmt.Sprint(values[i]) < fmt.Sprint(values[j]) })
			}
		}
	case []any:
		for _, value := range o {
			normalizeNFTSets(value)
		}
	}
}

func verifyMaintenanceBarrier(ctx context.Context, run netfilter.Lister, owner maintenanceOwner) error {
	actual, err := run.Output(ctx, "nft", "-j", "list", "table", "inet", maintenanceTable)
	if err != nil {
		return err
	}
	expected, err := json.Marshal(nftObject{"nftables": owner.objects()})
	if err != nil {
		return err
	}
	have, err := maintenanceInventory(actual)
	if err != nil {
		return err
	}
	want, err := maintenanceInventory(expected)
	if err != nil {
		return err
	}
	if len(have) != len(want) {
		return errors.New("maintenance barrier has unexpected or missing objects")
	}
	for name, rules := range want {
		if !slices.Equal(have[name], rules) {
			return fmt.Errorf("maintenance barrier does not match owned %s", name)
		}
	}
	return nil
}

func readMaintenanceOwner(path, token string) (maintenanceOwner, error) {
	var owner maintenanceOwner
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return owner, errors.New("requires a private maintenance ownership record")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return owner, err
	}
	if err := json.Unmarshal(raw, &owner); err != nil || !releaseID.MatchString(owner.ID) ||
		owner.Token != token || !managementInterface.MatchString(owner.Scope.LAN) ||
		len(owner.Scope.Sources) == 0 || len(owner.Local["ip"]) == 0 || len(owner.Local["ip6"]) == 0 {
		return owner, errors.New("maintenance record differs from the action lock or has an incomplete scope")
	}
	return owner, nil
}

type maintenanceProcess struct {
	PID        int
	Running    bool
	Command    []string
	Registered bool `json:"-"`
}

func managedMaintenanceProcess(ctx context.Context, run netfilter.Lister) (maintenanceProcess, error) {
	raw, err := run.Output(ctx, "ubus", "-t", "3", "call", "service", "list", `{"name":"keenproxy","verbose":true}`)
	if err != nil {
		return maintenanceProcess{}, err
	}
	var inventory map[string]struct {
		Instances map[string]maintenanceProcess
	}
	if err := json.Unmarshal(raw, &inventory); err != nil || inventory == nil {
		return maintenanceProcess{}, errors.New("cannot inspect the managed service")
	}
	service, present := inventory["keenproxy"]
	if !present {
		return maintenanceProcess{}, nil
	}
	p, found := service.Instances["instance1"]
	if len(service.Instances) != 1 || !found || p.Running && p.PID <= 1 || !p.Running && p.PID != 0 {
		return maintenanceProcess{}, errors.New("managed service has no stable single instance")
	}
	p.Registered = true
	return p, nil
}

func verifyMaintenanceProcess(ctx context.Context, run netfilter.Lister, procRoot, binary string) (bool, error) {
	first, err := managedMaintenanceProcess(ctx, run)
	if err != nil || first.PID == 0 {
		return false, err
	}
	proc := filepath.Join(procRoot, strconv.Itoa(first.PID))
	exe, err := os.Stat(filepath.Join(proc, "exe"))
	installed, installedErr := os.Stat(binary)
	if err != nil || installedErr != nil || !os.SameFile(exe, installed) {
		return false, errors.New("managed PID does not own the installed KeenProxy binary")
	}
	stat := filepath.Join(proc, "stat")
	start, err := readMaintenanceProcessStart(stat)
	if err != nil {
		return false, err
	}
	second, err := managedMaintenanceProcess(ctx, run)
	if err != nil || !reflect.DeepEqual(first, second) {
		return false, errors.New("managed process changed during verification")
	}
	current, err := readMaintenanceProcessStart(stat)
	if err != nil || start != current {
		return false, errors.New("managed PID start time changed during verification")
	}
	return true, nil
}

// A stopped procd registration may still be waiting to respawn. Stop that
// exact registration under the barrier before replacing any executable.
func verifyMaintenanceRollbackProcess(ctx context.Context, run netfilter.Lister, binary string) (bool, error) {
	p, err := managedMaintenanceProcess(ctx, run)
	if err != nil {
		return false, err
	}
	if p.Running {
		return verifyMaintenanceProcess(ctx, run, "/proc", binary)
	}
	args := p.Command
	if !p.Registered {
		return false, nil
	}
	if len(args) == 0 {
		return false, errors.New("stopped procd registration has no verifiable command")
	}
	direct := filepath.Clean(args[0]) == binary
	supervised := len(args) >= 6 && reflect.DeepEqual(args[:4],
		[]string{"/bin/sh", "-c", ". \"$1\"; shift; keenproxy_supervise \"$@\"", "keenproxy-launch"}) &&
		filepath.Clean(args[4]) == "/etc/init.d/keenproxy" && filepath.Clean(args[5]) == binary
	if !direct && !supervised {
		return false, errors.New("stopped procd registration is not the installed KeenProxy service")
	}
	second, err := managedMaintenanceProcess(ctx, run)
	if err != nil || !reflect.DeepEqual(p, second) {
		return false, errors.New("managed registration changed during rollback verification")
	}
	return true, nil
}

func readMaintenanceProcessStart(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	end := strings.LastIndexByte(string(raw), ')')
	fields := strings.Fields(string(raw[end+1:]))
	if end == -1 || len(fields) < 20 {
		return "", errors.New("cannot parse managed process start time")
	}
	return fields[19], nil
}
