package parser

import (
	"strings"
)

// YAMLNode represents a lightweight indentation-aware YAML entry with path and line number.
type YAMLNode struct {
	Key    string
	Value  string
	Path   string // Dot-separated hierarchical path, e.g. "spec.template.spec.containers.securityContext.privileged"
	Indent int
	Line   int
	Raw    string
}

// ParseYAMLLite parses Kubernetes manifests and docker-compose YAML files into path-indexed nodes
// without third-party dependencies, preserving exact line numbers for SARIF reporting.
func ParseYAMLLite(content string) []YAMLNode {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	type stackItem struct {
		indent int
		key    string
	}
	var stack []stackItem
	var nodes []YAMLNode

	for idx, rawLine := range lines {
		lineNum := idx + 1
		if strings.TrimSpace(rawLine) == "" || strings.HasPrefix(strings.TrimSpace(rawLine), "#") {
			continue
		}
		if strings.TrimSpace(rawLine) == "---" {
			stack = nil
			continue
		}

		// Compute leading spaces
		indent := 0
		for _, ch := range rawLine {
			if ch == ' ' {
				indent++
			} else if ch == '\t' {
				indent += 2
			} else {
				break
			}
		}

		trimmed := strings.TrimSpace(rawLine)
		isListItem := false
		if strings.HasPrefix(trimmed, "- ") {
			isListItem = true
			trimmed = strings.TrimSpace(trimmed[2:])
		} else if trimmed == "-" {
			continue
		}

		// Strip inline comments outside quotes
		trimmed = stripYAMLComment(trimmed)

		// Pop stack entries with indent >= current indent
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}

		colonIdx := strings.Index(trimmed, ":")
		if colonIdx == -1 {
			// Scalar list item (e.g. "- /var/run/docker.sock:/var/run/docker.sock")
			if isListItem {
				pathParts := make([]string, 0, len(stack))
				for _, s := range stack {
					pathParts = append(pathParts, s.key)
				}
				nodes = append(nodes, YAMLNode{
					Key:    "-",
					Value:  StripQuotes(trimmed),
					Path:   strings.Join(pathParts, "."),
					Indent: indent,
					Line:   lineNum,
					Raw:    strings.TrimSpace(rawLine),
				})
			}
			continue
		}

		key := strings.TrimSpace(trimmed[:colonIdx])
		val := strings.TrimSpace(trimmed[colonIdx+1:])
		val = StripQuotes(val)

		// Effective indent for list-item map keys (e.g. "- name: app" has key shifted right by 2)
		keyIndent := indent
		if isListItem {
			keyIndent += 2
		}

		pathParts := make([]string, 0, len(stack)+1)
		for _, s := range stack {
			pathParts = append(pathParts, s.key)
		}
		pathParts = append(pathParts, key)
		fullPath := strings.Join(pathParts, ".")

		nodes = append(nodes, YAMLNode{
			Key:    key,
			Value:  val,
			Path:   fullPath,
			Indent: keyIndent,
			Line:   lineNum,
			Raw:    strings.TrimSpace(rawLine),
		})

		if val == "" {
			stack = append(stack, stackItem{indent: indent, key: key})
		}
	}

	return nodes
}

func stripYAMLComment(s string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble && (i == 0 || s[i-1] == ' ') {
				return strings.TrimSpace(s[:i])
			}
		}
	}
	return s
}
