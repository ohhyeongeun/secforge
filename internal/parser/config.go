package parser

import (
	"strconv"
	"strings"
)

// KVEntry represents a key-value directive in sshd_config, login.defs, sysctl.conf, etc.
type KVEntry struct {
	Key   string
	Value string
	Line  int
	Raw   string
}

// ParseKeyValueConfig parses whitespace or '=' delimited config files (sshd_config, login.defs, sysctl).
func ParseKeyValueConfig(content string) []KVEntry {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var entries []KVEntry

	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// Strip inline comments
		if hashIdx := strings.Index(trimmed, "#"); hashIdx != -1 {
			trimmed = strings.TrimSpace(trimmed[:hashIdx])
		}
		if trimmed == "" {
			continue
		}

		var key, val string
		if eqIdx := strings.Index(trimmed, "="); eqIdx != -1 && !strings.Contains(trimmed[:eqIdx], " ") {
			key = strings.TrimSpace(trimmed[:eqIdx])
			val = strings.TrimSpace(trimmed[eqIdx+1:])
		} else {
			fields := strings.Fields(trimmed)
			if len(fields) < 2 {
				continue
			}
			key = fields[0]
			val = strings.Join(fields[1:], " ")
		}

		entries = append(entries, KVEntry{
			Key:   key,
			Value: val,
			Line:  idx + 1,
			Raw:   strings.TrimSpace(line),
		})
	}
	return entries
}

// PasswdEntry represents a parsed /etc/passwd line.
type PasswdEntry struct {
	Username string
	Password string
	UID      int
	GID      int
	GECOS    string
	HomeDir  string
	Shell    string
	Line     int
}

// ParsePasswd parses Linux /etc/passwd format.
func ParsePasswd(content string) []PasswdEntry {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var entries []PasswdEntry
	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		parts := strings.Split(trimmed, ":")
		if len(parts) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(parts[2])
		gid, err2 := strconv.Atoi(parts[3])
		if err1 != nil || err2 != nil {
			continue
		}
		entries = append(entries, PasswdEntry{
			Username: parts[0],
			Password: parts[1],
			UID:      uid,
			GID:      gid,
			GECOS:    parts[4],
			HomeDir:  parts[5],
			Shell:    parts[6],
			Line:     idx + 1,
		})
	}
	return entries
}

// NginxDirective represents a parsed directive inside an nginx.conf file.
type NginxDirective struct {
	Name   string
	Args   []string
	Line   int
	Raw    string
	Blocks []string // Context path e.g. ["http", "server"]
}

// ParseNginxConfig parses nginx.conf blocks and directives with context tracking.
func ParseNginxConfig(content string) []NginxDirective {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var directives []NginxDirective
	var blockStack []string

	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if hashIdx := strings.Index(trimmed, "#"); hashIdx != -1 {
			trimmed = strings.TrimSpace(trimmed[:hashIdx])
		}
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "}") {
			if len(blockStack) > 0 {
				blockStack = blockStack[:len(blockStack)-1]
			}
			continue
		}
		if strings.HasSuffix(trimmed, "{") {
			header := strings.TrimSpace(strings.TrimSuffix(trimmed, "{"))
			fields := strings.Fields(header)
			if len(fields) > 0 {
				blockStack = append(blockStack, fields[0])
			}
			continue
		}

		clean := strings.TrimSuffix(trimmed, ";")
		fields := strings.Fields(clean)
		if len(fields) == 0 {
			continue
		}
		ctx := make([]string, len(blockStack))
		copy(ctx, blockStack)
		directives = append(directives, NginxDirective{
			Name:   strings.ToLower(fields[0]),
			Args:   fields[1:],
			Line:   idx + 1,
			Raw:    strings.TrimSpace(line),
			Blocks: ctx,
		})
	}
	return directives
}
