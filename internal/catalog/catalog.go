// Package catalog holds the bundled routing presets that groups reference by
// ID. A preset is updated with each KeenProxy release; groups that reference
// it follow the bundled version. Presets are never removed from the catalog,
// so a saved reference stays valid after an update.
package catalog

import (
	"embed"
	"encoding/json"
	"strings"
)

//go:embed presets.json presets.version
var data embed.FS

// Preset is a named collection of domain suffixes and IP prefixes.
type Preset struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Category    string   `json:"category"`
	Domains     []string `json:"domains"`
	Prefixes    []string `json:"prefixes"`
	Description string   `json:"description"`
}

// Entries returns the preset's domains followed by its prefixes. The slice
// is new; the catalog's own data stays unchanged.
func (p Preset) Entries() []string {
	return append(append(make([]string, 0, len(p.Domains)+len(p.Prefixes)), p.Domains...), p.Prefixes...)
}

var presets, index, version = load()

func load() ([]Preset, map[string]int, string) {
	raw, err := data.ReadFile("presets.json")
	if err != nil {
		panic(err)
	}
	var list []Preset
	if err := json.Unmarshal(raw, &list); err != nil {
		panic(err)
	}
	index := make(map[string]int, len(list))
	for i, p := range list {
		index[p.ID] = i
	}
	v, err := data.ReadFile("presets.version")
	if err != nil {
		panic(err)
	}
	return list, index, strings.TrimSpace(string(v))
}

// All returns the presets in catalog order. Callers must not modify them.
func All() []Preset { return presets }

// Find returns the preset with id.
func Find(id string) (Preset, bool) {
	i, ok := index[id]
	if !ok {
		return Preset{}, false
	}
	return presets[i], true
}

// Version names the bundled catalog release, such as v0.2.1.
func Version() string { return version }
