package model

import (
	"strings"
	"testing"
)

func TestConfigProblemsFindTheirLines(t *testing.T) {
	src := strings.Replace(validYAML, "    target: block\n", "    target: finland\n", 1) +
		"provider_rules:\n  source: missing\n  overrides:\n    geosite:x: proxy\n"
	_, err := Parse([]byte(src))
	if err == nil {
		t.Fatal("invalid configuration accepted")
	}
	problems := ConfigProblems([]byte(src), err)
	lines := map[string]int{}
	for _, p := range problems {
		lines[strings.SplitN(p.Text, ":", 2)[0]] = p.Line
	}
	lineOf := func(needle string) int {
		for i, line := range strings.Split(src, "\n") {
			if strings.Contains(line, needle) {
				return i + 1
			}
		}
		return -1
	}
	if got, want := lines[`groups[1] "Ads"`], lineOf("- name: Ads"); got != want {
		t.Errorf("group problem on line %d, want %d (%+v)", got, want, problems)
	}
	if got, want := lines["provider_rules.overrides[geosite"], lineOf("geosite:x: proxy"); got != want {
		t.Errorf("override problem on line %d, want %d (%+v)", got, want, problems)
	}

	// The parser names the line itself; unknown fields carry theirs too.
	broken := "schema_version: 3\nlan: {interface: br0}\ngroups:\n  - name: x\n    target: direct\n    entrys: [a]\n"
	_, err = Parse([]byte(broken))
	problems = ConfigProblems([]byte(broken), err)
	if len(problems) != 1 || problems[0].Line != 6 || !strings.Contains(problems[0].Text, "entrys") {
		t.Fatalf("unknown field problem = %+v", problems)
	}
	if ConfigProblems(nil, nil) != nil {
		t.Fatal("no error produced problems")
	}
}
