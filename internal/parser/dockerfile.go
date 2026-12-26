package parser

import (
	"strings"
)

// DockerInstruction represents a parsed Dockerfile instruction with line tracking.
type DockerInstruction struct {
	Command   string   // Uppercase instruction name: FROM, RUN, USER, ENV, COPY, ADD, EXPOSE, HEALTHCHECK...
	Args      string   // Raw joined arguments
	Fields    []string // Whitespace-split fields
	StartLine int
	EndLine   int
}

// ParseDockerfile parses a Dockerfile handling backslash line continuations and comments.
func ParseDockerfile(content string) []DockerInstruction {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var instructions []DockerInstruction

	var buf strings.Builder
	startLine := 0

	flush := func(endLine int) {
		raw := strings.TrimSpace(buf.String())
		buf.Reset()
		if raw == "" || strings.HasPrefix(raw, "#") {
			return
		}
		fields := strings.Fields(raw)
		if len(fields) == 0 {
			return
		}
		cmd := strings.ToUpper(fields[0])
		args := strings.TrimSpace(raw[len(fields[0]):])
		instructions = append(instructions, DockerInstruction{
			Command:   cmd,
			Args:      args,
			Fields:    fields[1:],
			StartLine: startLine,
			EndLine:   endLine,
		})
	}

	for idx, line := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(line)
		if buf.Len() == 0 {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			startLine = lineNum
		} else if strings.HasPrefix(trimmed, "#") {
			// Comment inside continued instruction
			continue
		}

		if strings.HasSuffix(trimmed, "\\") {
			buf.WriteString(strings.TrimSuffix(trimmed, "\\"))
			buf.WriteString(" ")
			continue
		}
		buf.WriteString(trimmed)
		flush(lineNum)
	}
	if buf.Len() > 0 {
		flush(len(lines))
	}

	return instructions
}
