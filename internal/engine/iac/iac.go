package iac

import (
	"context"
	"fmt"
	goparser "go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/ohhyeongeun/secforge/internal/engine"
	"github.com/ohhyeongeun/secforge/internal/model"
	"github.com/ohhyeongeun/secforge/internal/parser"
)

// Engine audits Dockerfile, docker-compose, Kubernetes YAML, and Terraform (.tf) files against CIS benchmarks.
type Engine struct{}

func New() *Engine { return &Engine{} }

func (e *Engine) Name() string     { return "iac" }
func (e *Engine) Category() string { return "IAC" }
func (e *Engine) Description() string {
	return "Infrastructure-as-Code & Container CIS Misconfiguration scanner (Dockerfile, Compose, Kubernetes, Terraform)"
}

func (e *Engine) Scan(ctx context.Context, cfg engine.ScanConfig) ([]model.Finding, error) {
	var findings []model.Finding
	counter := 0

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
			if d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}

		base := strings.ToLower(d.Name())
		ext := strings.ToLower(filepath.Ext(base))
		rel, _ := filepath.Rel(cfg.TargetDir, path)
		if rel == "" {
			rel = path
		}

		switch {
		case base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile"):
			findings = append(findings, scanDockerfile(path, rel, &counter)...)
		case ext == ".yml" || ext == ".yaml":
			findings = append(findings, scanYAML(path, rel, base, &counter)...)
		case ext == ".tf":
			findings = append(findings, scanTerraform(path, rel, &counter)...)
		}
		return nil
	})
	return findings, err
}

func scanDockerfile(absPath, relPath string, counter *int) []model.Finding {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil
	}
	// A Go parser source file can also match Dockerfile.*. Preserve
	// Dockerfile.go as a valid build filename when it contains Docker syntax.
	if strings.EqualFold(filepath.Base(absPath), "dockerfile.go") {
		if _, err := goparser.ParseFile(token.NewFileSet(), absPath, data, goparser.PackageClauseOnly); err == nil {
			return nil
		}
	}
	insts := parser.ParseDockerfile(string(data))
	var out []model.Finding

	add := func(ruleID, compliance, title, desc string, sev model.Severity, line int, snippet, rem string) {
		*counter++
		out = append(out, model.Finding{
			ID:          fmt.Sprintf("IAC-%04d", *counter),
			RuleID:      ruleID,
			Title:       title,
			Description: desc,
			Severity:    sev,
			Category:    "IAC",
			SourceTool:  "SecForge-IaC",
			Location:    model.Location{File: relPath, StartLine: line, EndLine: line, Snippet: snippet},
			Compliance:  compliance,
			Remediation: rem,
			Confidence:  "HIGH",
		})
	}

	hasNonRootUser := false
	hasHealthcheck := false
	lastFromLine := 1

	for _, inst := range insts {
		raw := inst.Command + " " + inst.Args
		switch inst.Command {
		case "FROM":
			lastFromLine = inst.StartLine
			if len(inst.Fields) > 0 {
				img := inst.Fields[0]
				if img != "scratch" && (!strings.Contains(img, ":") || strings.HasSuffix(img, ":latest")) {
					add("IAC-DOCKER-002", "CIS Docker 4.7", "Unpinned or ':latest' Base Image Tag",
						fmt.Sprintf("Base image '%s' does not pin an immutable version or digest.", img),
						model.SeverityMedium, inst.StartLine, raw,
						"Pin the base image to a specific version tag or SHA-256 digest (e.g. alpine:3.20@sha256:...).")
				}
			}
		case "USER":
			u := strings.TrimSpace(strings.ToLower(inst.Args))
			if u == "root" || u == "0" || strings.HasPrefix(u, "0:") {
				add("IAC-DOCKER-001", "CIS Docker 4.1", "Container Explicitly Configured to Run as Root",
					"Running containers as root expands blast radius upon container escape.",
					model.SeverityHigh, inst.StartLine, raw,
					"Create and switch to a non-root user (e.g. 'USER 10001:10001').")
			} else if u != "" {
				hasNonRootUser = true
			}
		case "ENV", "ARG":
			lower := strings.ToLower(inst.Args)
			if strings.Contains(lower, "password") || strings.Contains(lower, "secret") ||
				strings.Contains(lower, "api_key") || strings.Contains(lower, "token") {
				add("IAC-DOCKER-003", "CIS Docker 4.10", "Hardcoded Secret in Dockerfile ENV/ARG",
					"Secrets baked into Dockerfile layers remain recoverable via 'docker history'.",
					model.SeverityCritical, inst.StartLine, raw,
					"Use Docker BuildKit secrets (--mount=type=secret) or runtime secret injection.")
			}
		case "ADD":
			if strings.Contains(inst.Args, "http://") || strings.Contains(inst.Args, "https://") {
				add("IAC-DOCKER-004", "CIS Docker 4.9", "Remote URL Fetched via ADD Instruction",
					"Using ADD with remote URLs skips checksum verification and inflates image layers.",
					model.SeverityMedium, inst.StartLine, raw,
					"Use COPY for local files, or curl/wget with SHA-256 verification inside RUN.")
			}
		case "RUN":
			lower := strings.ToLower(inst.Args)
			if (strings.Contains(lower, "curl ") || strings.Contains(lower, "wget ")) &&
				(strings.Contains(lower, "| sh") || strings.Contains(lower, "| bash")) {
				add("IAC-DOCKER-006", "CIS Docker 4.7", "Pipe-to-Shell Execution in Dockerfile RUN",
					"Downloading and piping remote scripts directly into a shell risks supply-chain compromise.",
					model.SeverityHigh, inst.StartLine, raw,
					"Download the script, verify its cryptographic hash/signature, then execute it.")
			}
		case "HEALTHCHECK":
			hasHealthcheck = true
		}
	}

	if len(insts) > 0 && !hasNonRootUser {
		alreadyRootFlagged := false
		for _, f := range out {
			if f.RuleID == "IAC-DOCKER-001" {
				alreadyRootFlagged = true
			}
		}
		if !alreadyRootFlagged {
			add("IAC-DOCKER-001", "CIS Docker 4.1", "Missing Non-Root USER Instruction in Dockerfile",
				"No non-root USER instruction found; container will default to UID 0 (root).",
				model.SeverityHigh, lastFromLine, "Dockerfile (no USER)",
				"Add a non-root user and specify 'USER appuser' before ENTRYPOINT/CMD.")
		}
	}
	if len(insts) > 0 && !hasHealthcheck {
		add("IAC-DOCKER-005", "CIS Docker 4.6", "Missing HEALTHCHECK Instruction",
			"Dockerfile lacks a HEALTHCHECK instruction for automated liveness verification.",
			model.SeverityLow, lastFromLine, "Dockerfile (no HEALTHCHECK)",
			"Add a HEALTHCHECK instruction (e.g. HEALTHCHECK CMD curl -f http://localhost:8080/health || exit 1).")
	}

	return out
}

func scanYAML(absPath, relPath, base string, counter *int) []model.Finding {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil
	}
	content := string(data)
	// Skip non-K8s, non-Compose YAML (e.g. GitHub Actions workflows)
	isCompose := strings.Contains(base, "compose")
	isK8s := strings.Contains(content, "apiVersion:") && strings.Contains(content, "kind:")
	if !isCompose && !isK8s {
		return nil
	}

	nodes := parser.ParseYAMLLite(content)
	var out []model.Finding

	add := func(ruleID, compliance, title, desc string, sev model.Severity, line int, snippet, rem string) {
		*counter++
		out = append(out, model.Finding{
			ID:          fmt.Sprintf("IAC-%04d", *counter),
			RuleID:      ruleID,
			Title:       title,
			Description: desc,
			Severity:    sev,
			Category:    "IAC",
			SourceTool:  "SecForge-IaC",
			Location:    model.Location{File: relPath, StartLine: line, EndLine: line, Snippet: snippet},
			Compliance:  compliance,
			Remediation: rem,
			Confidence:  "HIGH",
		})
	}

	hasResourceLimits := false

	for _, n := range nodes {
		k := strings.ToLower(n.Key)
		v := strings.ToLower(n.Value)
		p := strings.ToLower(n.Path)

		if k == "privileged" && v == "true" {
			add("IAC-K8S-001", "CIS K8s 5.2.1", "Privileged Container Enabled",
				"Container runs in privileged mode with full host kernel capabilities.",
				model.SeverityCritical, n.Line, n.Raw,
				"Set 'privileged: false' and grant only minimal required Linux capabilities.")
		}
		if k == "allowprivilegeescalation" && v == "true" {
			add("IAC-K8S-003", "CIS K8s 5.2.5", "Privilege Escalation Allowed",
				"Container allows child processes to gain more privileges than their parent.",
				model.SeverityHigh, n.Line, n.Raw,
				"Set 'allowPrivilegeEscalation: false' in securityContext.")
		}
		if (k == "runasuser" && v == "0") || (k == "runasnonroot" && v == "false") {
			add("IAC-K8S-002", "CIS K8s 5.2.6", "Container Configured to Run as Root",
				fmt.Sprintf("Manifest sets '%s: %s', allowing root execution.", n.Key, n.Value),
				model.SeverityHigh, n.Line, n.Raw,
				"Set 'runAsNonRoot: true' and a non-zero 'runAsUser' (e.g. 10001).")
		}
		if (k == "hostnetwork" && v == "true") || (k == "network_mode" && v == "host") || (k == "hostpid" && v == "true") {
			add("IAC-K8S-004", "CIS K8s 5.2.4", "Host Namespace Sharing Enabled",
				fmt.Sprintf("'%s: %s' shares host network/PID namespace with the container.", n.Key, n.Value),
				model.SeverityHigh, n.Line, n.Raw,
				"Disable hostNetwork/hostPID and use isolated container networking.")
		}
		if strings.Contains(v, "/var/run/docker.sock") {
			add("IAC-COMPOSE-002", "CIS Docker 5.31", "Docker Socket Mounted Inside Container",
				"Mounting /var/run/docker.sock grants root-equivalent control over the host Docker daemon.",
				model.SeverityCritical, n.Line, n.Raw,
				"Remove the docker.sock volume mount or use a restricted rootless proxy.")
		}
		if strings.Contains(p, "resources.limits") || k == "limits" {
			hasResourceLimits = true
		}
	}

	if isK8s && !hasResourceLimits {
		add("IAC-K8S-005", "CIS K8s 5.4", "Missing Container CPU/Memory Resource Limits",
			"Kubernetes workload does not define resources.limits, risking node DoS via resource exhaustion.",
			model.SeverityMedium, 1, "spec.template.spec.containers",
			"Define both cpu and memory limits under spec.template.spec.containers[].resources.limits.")
	}

	return out
}

func scanTerraform(absPath, relPath string, counter *int) []model.Finding {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil
	}
	content := string(data)
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	tokens := parser.NewLexer(content).Tokenize()
	var out []model.Finding

	add := func(ruleID, compliance, title, desc string, sev model.Severity, line int, rem string) {
		*counter++
		snippet := ""
		if line >= 1 && line <= len(lines) {
			snippet = strings.TrimSpace(lines[line-1])
		}
		out = append(out, model.Finding{
			ID:          fmt.Sprintf("IAC-%04d", *counter),
			RuleID:      ruleID,
			Title:       title,
			Description: desc,
			Severity:    sev,
			Category:    "IAC",
			SourceTool:  "SecForge-IaC",
			Location:    model.Location{File: relPath, StartLine: line, EndLine: line, Snippet: snippet},
			Compliance:  compliance,
			Remediation: rem,
			Confidence:  "HIGH",
		})
	}

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]

		// 1. Wide-open CIDR 0.0.0.0/0 in cidr_blocks
		if tok.Kind == parser.TokenString && parser.StripQuotes(tok.Literal) == "0.0.0.0/0" {
			// Check nearby context for ingress/cidr_blocks
			if hasNearbyIdent(tokens, i, 8, "cidr_blocks") {
				add("IAC-TF-001", "CIS AWS 5.2", "Security Group Open to 0.0.0.0/0",
					"Terraform security group rule permits unrestricted inbound access from the entire internet (0.0.0.0/0).",
					model.SeverityCritical, tok.Line,
					"Restrict cidr_blocks to trusted corporate VPN/bastion IP ranges.")
			}
		}

		// 2. Public S3 ACL
		if tok.Kind == parser.TokenIdent && tok.Literal == "acl" &&
			i+2 < len(tokens) && tokens[i+1].Kind == parser.TokenAssign && tokens[i+2].Kind == parser.TokenString {
			val := parser.StripQuotes(tokens[i+2].Literal)
			if val == "public-read" || val == "public-read-write" {
				add("IAC-TF-002", "CIS AWS 2.1.5", "Publicly Accessible S3 Bucket ACL",
					fmt.Sprintf("S3 bucket ACL is set to '%s', exposing bucket contents publicly.", val),
					model.SeverityCritical, tok.Line,
					"Set acl = \"private\" and attach aws_s3_bucket_public_access_block.")
			}
		}

		// 3. Unencrypted RDS / EBS storage
		if tok.Kind == parser.TokenIdent && (tok.Literal == "storage_encrypted" || tok.Literal == "encrypted") &&
			i+2 < len(tokens) && tokens[i+1].Kind == parser.TokenAssign && tokens[i+2].Literal == "false" {
			add("IAC-TF-003", "CIS AWS 2.3.1", "Cloud Storage Encryption Disabled",
				fmt.Sprintf("Terraform sets '%s = false', leaving data at rest unencrypted.", tok.Literal),
				model.SeverityHigh, tok.Line,
				fmt.Sprintf("Set '%s = true' and configure a KMS customer-managed key.", tok.Literal))
		}

		// 4. Publicly accessible RDS database
		if tok.Kind == parser.TokenIdent && tok.Literal == "publicly_accessible" &&
			i+2 < len(tokens) && tokens[i+1].Kind == parser.TokenAssign && tokens[i+2].Literal == "true" {
			add("IAC-TF-004", "CIS AWS 2.3.2", "Database Publicly Accessible",
				"Database resource has 'publicly_accessible = true', exposing it to the public internet.",
				model.SeverityCritical, tok.Line,
				"Set 'publicly_accessible = false' and place the database in a private subnet.")
		}
	}

	return out
}

func hasNearbyIdent(tokens []parser.Token, idx, window int, name string) bool {
	start := idx - window
	if start < 0 {
		start = 0
	}
	for i := start; i < idx; i++ {
		if tokens[i].Kind == parser.TokenIdent && tokens[i].Literal == name {
			return true
		}
	}
	return false
}
