package kisa

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/ohhyeongeun/secforge/internal/engine"
	"github.com/ohhyeongeun/secforge/internal/model"
	"github.com/ohhyeongeun/secforge/internal/parser"
)

// Engine audits Linux OS and Web Server configurations against KISA 주요정보통신기반시설 취약점 점검 가이드.
type Engine struct{}

func New() *Engine { return &Engine{} }

func (e *Engine) Name() string     { return "kisa" }
func (e *Engine) Category() string { return "KISA" }
func (e *Engine) Description() string {
	return "KISA 주요정보통신기반시설 Linux/OS & Nginx/Web compliance auditor (U-01~U-53 & Web hardening)"
}

func (e *Engine) Scan(ctx context.Context, cfg engine.ScanConfig) ([]model.Finding, error) {
	var findings []model.Finding
	counter := 0

	// 1. Scan offline config bundles inside TargetDir (cross-platform: works on Windows, macOS, Linux)
	err := filepath.WalkDir(cfg.TargetDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}

		base := strings.ToLower(d.Name())
		rel, _ := filepath.Rel(cfg.TargetDir, path)
		if rel == "" {
			rel = path
		}

		switch {
		case base == "sshd_config":
			findings = append(findings, auditSSHDConfig(path, rel, &counter)...)
		case base == "passwd":
			findings = append(findings, auditPasswd(path, rel, &counter)...)
		case base == "login.defs":
			findings = append(findings, auditLoginDefs(path, rel, &counter)...)
		case base == "nginx.conf" || strings.HasSuffix(base, ".nginx.conf"):
			findings = append(findings, auditNginx(path, rel, &counter)...)
		}
		return nil
	})
	if err != nil {
		return findings, err
	}

	// 2. Optionally audit live host /etc configs when running on Linux with --live-host
	if cfg.IncludeLive && runtime.GOOS == "linux" {
		liveTargets := map[string]func(string, string, *int) []model.Finding{
			"/etc/ssh/sshd_config": auditSSHDConfig,
			"/etc/passwd":          auditPasswd,
			"/etc/login.defs":      auditLoginDefs,
			"/etc/nginx/nginx.conf": auditNginx,
		}
		for p, fn := range liveTargets {
			if _, statErr := os.Stat(p); statErr == nil {
				findings = append(findings, fn(p, p, &counter)...)
			}
		}
	}

	return findings, nil
}

func auditSSHDConfig(absPath, relPath string, counter *int) []model.Finding {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil
	}
	entries := parser.ParseKeyValueConfig(string(data))
	var out []model.Finding

	add := func(ruleID, compliance, title, desc string, sev model.Severity, line int, snippet, rem string) {
		*counter++
		out = append(out, model.Finding{
			ID:          fmt.Sprintf("KISA-%04d", *counter),
			RuleID:      ruleID,
			Title:       title,
			Description: desc,
			Severity:    sev,
			Category:    "KISA",
			SourceTool:  "SecForge-KISA",
			Location:    model.Location{File: relPath, StartLine: line, EndLine: line, Snippet: snippet},
			Compliance:  compliance,
			Remediation: rem,
			Confidence:  "HIGH",
		})
	}

	for _, e := range entries {
		k := strings.ToLower(e.Key)
		v := strings.ToLower(e.Value)
		switch k {
		case "permitrootlogin":
			if v == "yes" || v == "without-password" || v == "prohibit-password" {
				sev := model.SeverityCritical
				if v != "yes" {
					sev = model.SeverityMedium
				}
				add("KISA-U-01", "KISA U-01", "SSH Root Remote Login Allowed",
					fmt.Sprintf("sshd_config sets 'PermitRootLogin %s', permitting direct root login.", e.Value),
					sev, e.Line, e.Raw,
					"Set 'PermitRootLogin no' in /etc/ssh/sshd_config and restart sshd.")
			}
		case "permitemptypasswords":
			if v == "yes" {
				add("KISA-U-02", "KISA U-02", "SSH Empty Passwords Permitted",
					"sshd_config allows accounts with empty passwords to log in remotely.",
					model.SeverityCritical, e.Line, e.Raw,
					"Set 'PermitEmptyPasswords no' in /etc/ssh/sshd_config.")
			}
		case "passwordauthentication":
			if v == "yes" {
				add("KISA-U-45", "KISA U-45", "SSH Password Authentication Enabled",
					"Password-based SSH authentication is enabled, increasing brute-force risk.",
					model.SeverityMedium, e.Line, e.Raw,
					"Use SSH key-based authentication and set 'PasswordAuthentication no'.")
			}
		case "protocol":
			if strings.Contains(v, "1") {
				add("KISA-U-60", "KISA U-60", "Legacy SSH Protocol v1 Enabled",
					fmt.Sprintf("sshd_config allows insecure SSH Protocol '%s'.", e.Value),
					model.SeverityHigh, e.Line, e.Raw,
					"Enforce 'Protocol 2' only in /etc/ssh/sshd_config.")
			}
		}
	}
	return out
}

func auditPasswd(absPath, relPath string, counter *int) []model.Finding {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil
	}
	entries := parser.ParsePasswd(string(data))
	var out []model.Finding

	systemAccounts := map[string]bool{
		"daemon": true, "bin": true, "sys": true, "adm": true, "listen": true,
		"nobody": true, "nobody4": true, "noaccess": true, "diag": true,
		"operator": true, "games": true, "gopher": true, "sync": true,
	}

	add := func(ruleID, compliance, title, desc string, sev model.Severity, line int, snippet, rem string) {
		*counter++
		out = append(out, model.Finding{
			ID:          fmt.Sprintf("KISA-%04d", *counter),
			RuleID:      ruleID,
			Title:       title,
			Description: desc,
			Severity:    sev,
			Category:    "KISA",
			SourceTool:  "SecForge-KISA",
			Location:    model.Location{File: relPath, StartLine: line, EndLine: line, Snippet: snippet},
			Compliance:  compliance,
			Remediation: rem,
			Confidence:  "HIGH",
		})
	}

	for _, u := range entries {
		raw := fmt.Sprintf("%s:%s:%d:%d::%s:%s", u.Username, u.Password, u.UID, u.GID, u.HomeDir, u.Shell)
		if u.Password != "x" && u.Password != "*" && u.Password != "!" {
			add("KISA-U-04", "KISA U-04", "Shadow Password Not Enforced",
				fmt.Sprintf("Account '%s' stores password field directly in /etc/passwd instead of /etc/shadow.", u.Username),
				model.SeverityHigh, u.Line, raw,
				"Run 'pwconv' to migrate password hashes into /etc/shadow.")
		}
		if u.UID == 0 && u.Username != "root" {
			add("KISA-U-44", "KISA U-44", "Non-Root Account Assigned UID 0",
				fmt.Sprintf("Account '%s' has UID 0 (root equivalent privileges).", u.Username),
				model.SeverityCritical, u.Line, raw,
				"Change the account UID using 'usermod -u <new_uid>' or remove the unauthorized account.")
		}
		if systemAccounts[u.Username] && !strings.HasSuffix(u.Shell, "nologin") && !strings.HasSuffix(u.Shell, "false") {
			add("KISA-U-53", "KISA U-53", "Interactive Shell Assigned to System Account",
				fmt.Sprintf("System account '%s' has interactive shell '%s'.", u.Username, u.Shell),
				model.SeverityMedium, u.Line, raw,
				"Set shell to /sbin/nologin or /bin/false using 'usermod -s /sbin/nologin <user>'.")
		}
	}
	return out
}

func auditLoginDefs(absPath, relPath string, counter *int) []model.Finding {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil
	}
	entries := parser.ParseKeyValueConfig(string(data))
	var out []model.Finding

	add := func(ruleID, compliance, title, desc string, sev model.Severity, line int, snippet, rem string) {
		*counter++
		out = append(out, model.Finding{
			ID:          fmt.Sprintf("KISA-%04d", *counter),
			RuleID:      ruleID,
			Title:       title,
			Description: desc,
			Severity:    sev,
			Category:    "KISA",
			SourceTool:  "SecForge-KISA",
			Location:    model.Location{File: relPath, StartLine: line, EndLine: line, Snippet: snippet},
			Compliance:  compliance,
			Remediation: rem,
			Confidence:  "HIGH",
		})
	}

	for _, e := range entries {
		val, err := strconv.Atoi(e.Value)
		if err != nil {
			continue
		}
		switch strings.ToUpper(e.Key) {
		case "PASS_MAX_DAYS":
			if val > 90 {
				add("KISA-U-47", "KISA U-47", "Password Maximum Age Exceeds 90 Days",
					fmt.Sprintf("PASS_MAX_DAYS is set to %d days (KISA guideline recommends <= 90 days).", val),
					model.SeverityMedium, e.Line, e.Raw,
					"Set 'PASS_MAX_DAYS 90' in /etc/login.defs.")
			}
		case "PASS_MIN_LEN":
			if val < 8 {
				add("KISA-U-46", "KISA U-46", "Minimum Password Length Below 8 Characters",
					fmt.Sprintf("PASS_MIN_LEN is set to %d (KISA guideline recommends >= 8).", val),
					model.SeverityHigh, e.Line, e.Raw,
					"Set 'PASS_MIN_LEN 8' (or higher) in /etc/login.defs.")
			}
		}
	}
	return out
}

func auditNginx(absPath, relPath string, counter *int) []model.Finding {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil
	}
	directives := parser.ParseNginxConfig(string(data))
	var out []model.Finding

	add := func(ruleID, compliance, title, desc string, sev model.Severity, line int, snippet, rem string) {
		*counter++
		out = append(out, model.Finding{
			ID:          fmt.Sprintf("KISA-%04d", *counter),
			RuleID:      ruleID,
			Title:       title,
			Description: desc,
			Severity:    sev,
			Category:    "KISA",
			SourceTool:  "SecForge-KISA",
			Location:    model.Location{File: relPath, StartLine: line, EndLine: line, Snippet: snippet},
			Compliance:  compliance,
			Remediation: rem,
			Confidence:  "HIGH",
		})
	}

	hasServerTokensOff := false
	hasHSTS := false
	hasXFO := false

	for _, d := range directives {
		joined := strings.Join(d.Args, " ")
		switch d.Name {
		case "server_tokens":
			if strings.EqualFold(joined, "off") {
				hasServerTokensOff = true
			} else if strings.EqualFold(joined, "on") {
				add("KISA-WEB-01", "KISA U-71", "Nginx Server Version Banner Exposed",
					"server_tokens is enabled, revealing exact Nginx version in HTTP responses and error pages.",
					model.SeverityLow, d.Line, d.Raw,
					"Set 'server_tokens off;' in the http or server block.")
			}
		case "autoindex":
			if strings.EqualFold(joined, "on") {
				add("KISA-WEB-02", "KISA U-35", "Web Directory Listing Enabled (autoindex on)",
					"Directory browsing is enabled in Nginx, potentially exposing sensitive files.",
					model.SeverityHigh, d.Line, d.Raw,
					"Set 'autoindex off;' in nginx.conf.")
			}
		case "ssl_protocols":
			for _, proto := range d.Args {
				p := strings.ToUpper(proto)
				if p == "SSLV2" || p == "SSLV3" || p == "TLSV1" || p == "TLSV1.1" {
					add("KISA-WEB-03", "KISA WEB-TLS", "Weak SSL/TLS Protocol Enabled in Nginx",
						fmt.Sprintf("Deprecated protocol '%s' is enabled in ssl_protocols.", proto),
						model.SeverityHigh, d.Line, d.Raw,
						"Restrict to 'ssl_protocols TLSv1.2 TLSv1.3;' only.")
					break
				}
			}
		case "add_header":
			lower := strings.ToLower(joined)
			if strings.Contains(lower, "strict-transport-security") {
				hasHSTS = true
			}
			if strings.Contains(lower, "x-frame-options") {
				hasXFO = true
			}
		}
	}

	if !hasServerTokensOff && len(directives) > 0 {
		// Only report missing server_tokens off if not already explicitly flagged as "on"
		alreadyFlagged := false
		for _, f := range out {
			if f.RuleID == "KISA-WEB-01" {
				alreadyFlagged = true
			}
		}
		if !alreadyFlagged {
			add("KISA-WEB-01", "KISA U-71", "Nginx server_tokens Not Disabled",
				"server_tokens defaults to 'on' in Nginx, exposing server version information.",
				model.SeverityLow, 1, "http { ... }",
				"Explicitly add 'server_tokens off;' inside the http block.")
		}
	}
	if len(directives) > 0 && (!hasHSTS || !hasXFO) {
		add("KISA-WEB-04", "KISA WEB-HDR", "Missing Recommended HTTP Security Headers in Nginx",
			"Nginx configuration is missing Strict-Transport-Security (HSTS) and/or X-Frame-Options headers.",
			model.SeverityMedium, 1, "server { ... }",
			"Add 'add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;' and 'add_header X-Frame-Options \"DENY\" always;'.")
	}

	return out
}
