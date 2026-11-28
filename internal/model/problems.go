package model

import (
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// ConfigProblem is one reason a configuration file was refused, with the
// line it concerns when known (0 otherwise). Text is the English message of
// the parser or validator.
type ConfigProblem struct {
	Line int
	Text string
}

var (
	yamlLine    = regexp.MustCompile(`line (\d+): `)
	pathSegment = regexp.MustCompile(`^([a-z_]+)(?:\[(\d+)\])?$`)
)

// ConfigProblems splits the error Parse returned for raw into problems and
// finds the line of each: from the YAML parser's own message, or by walking
// the path a validation message starts with, such as groups[5] or
// provider_rules.overrides[key].
func ConfigProblems(raw []byte, err error) []ConfigProblem {
	if err == nil {
		return nil
	}
	text := err.Error()
	if rest, ok := strings.CutPrefix(text, "invalid configuration:\n"); ok {
		var root yaml.Node
		_ = yaml.Unmarshal(raw, &root)
		var out []ConfigProblem
		for line := range strings.SplitSeq(rest, "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				out = append(out, ConfigProblem{Line: pathLine(&root, line), Text: line})
			}
		}
		return out
	}
	var out []ConfigProblem
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasSuffix(line, "yaml: unmarshal errors:") {
			continue
		}
		problem := ConfigProblem{Text: line}
		if m := yamlLine.FindStringSubmatch(line); m != nil {
			problem.Line, _ = strconv.Atoi(m[1])
		}
		out = append(out, problem)
	}
	return out
}

// pathLine returns the line of the deepest node the message's leading path
// names, or 0.
func pathLine(root *yaml.Node, message string) int {
	path, _, _ := strings.Cut(message, " ")
	path = strings.TrimSuffix(path, ":")
	node := root
	if node.Kind == yaml.DocumentNode && len(node.Content) > 0 {
		node = node.Content[0]
	}
	line := 0
	for segment := range strings.SplitSeq(path, ".") {
		key, index := segment, -1
		if open := strings.IndexByte(segment, '['); open > 0 && strings.HasSuffix(segment, "]") {
			key = segment[:open]
			if n, err := strconv.Atoi(segment[open+1 : len(segment)-1]); err == nil {
				index = n
			} else {
				// A map key, such as provider_rules.overrides[geosite:x].
				next := mappingValue(mappingValue(node, key), segment[open+1:len(segment)-1])
				if next == nil {
					next = mappingValue(node, key)
				}
				if next != nil {
					line = next.Line
				}
				return line
			}
		}
		if !pathSegment.MatchString(segment) && index < 0 {
			return line
		}
		value := mappingValue(node, key)
		if value == nil {
			return line
		}
		node, line = value, value.Line
		if index >= 0 {
			if value.Kind != yaml.SequenceNode || index >= len(value.Content) {
				return line
			}
			node, line = value.Content[index], value.Content[index].Line
		}
	}
	return line
}

func mappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}
