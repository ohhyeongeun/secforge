package openapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ohhyeongeun/secforge/internal/engine"
	"github.com/ohhyeongeun/secforge/internal/model"
)

// Engine audits OpenAPI 3.0 / Swagger 2.0 specs against OWASP API Security Top 10 (2023)
// and optionally performs a safe, non-destructive HTTP/TLS header check on a live endpoint.
type Engine struct{}

func New() *Engine { return &Engine{} }

func (e *Engine) Name() string     { return "openapi" }
func (e *Engine) Category() string { return "OPENAPI" }
func (e *Engine) Description() string {
	return "OpenAPI/Swagger OWASP API Security Top 10 analyzer + optional safe HTTP/TLS security header prober"
}

type openAPISpec struct {
	OpenAPI    string                          `json:"openapi"`
	Swagger    string                          `json:"swagger"`
	Servers    []struct{ URL string `json:"url"` } `json:"servers"`
	Schemes    []string                        `json:"schemes"`
	Security   []map[string][]string           `json:"security"`
	Paths      map[string]map[string]operation `json:"paths"`
	Components struct {
		SecuritySchemes map[string]securityScheme `json:"securitySchemes"`
		Schemas         map[string]schemaObj      `json:"schemas"`
	} `json:"components"`
}

type operation struct {
	Summary   string                `json:"summary"`
	Security  []map[string][]string `json:"security"`
	Responses map[string]struct {
		Description string                 `json:"description"`
		Headers     map[string]any         `json:"headers"`
	} `json:"responses"`
}

type securityScheme struct {
	Type   string `json:"type"`
	Scheme string `json:"scheme"`
	In     string `json:"in"`
	Name   string `json:"name"`
}

type schemaObj struct {
	Properties map[string]any `json:"properties"`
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
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}

		if strings.ToLower(filepath.Ext(d.Name())) != ".json" {
			return nil
		}
		rel, _ := filepath.Rel(cfg.TargetDir, path)
		if rel == "" {
			rel = path
		}
		findings = append(findings, scanSpecFile(path, rel, &counter)...)
		return nil
	})
	if err != nil {
		return findings, err
	}

	if cfg.LiveURL != "" {
		findings = append(findings, probeLiveEndpoint(ctx, cfg.LiveURL, &counter)...)
	}

	return findings, nil
}

func scanSpecFile(absPath, relPath string, counter *int) []model.Finding {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil
	}
	var spec openAPISpec
	if err := json.Unmarshal(data, &spec); err != nil {
		return nil
	}
	if spec.OpenAPI == "" && spec.Swagger == "" {
		return nil
	}

	var out []model.Finding
	add := func(ruleID, compliance, title, desc string, sev model.Severity, endpoint, rem string) {
		*counter++
		out = append(out, model.Finding{
			ID:          fmt.Sprintf("API-%04d", *counter),
			RuleID:      ruleID,
			Title:       title,
			Description: desc,
			Severity:    sev,
			Category:    "OPENAPI",
			SourceTool:  "SecForge-OpenAPI",
			Location:    model.Location{File: relPath, Endpoint: endpoint, Snippet: endpoint},
			Compliance:  compliance,
			Remediation: rem,
			Confidence:  "HIGH",
		})
	}

	// 1. Insecure HTTP transport in servers/schemes
	for _, srv := range spec.Servers {
		if strings.HasPrefix(strings.ToLower(srv.URL), "http://") && !strings.Contains(srv.URL, "localhost") && !strings.Contains(srv.URL, "127.0.0.1") {
			add("API-OWASP-001", "OWASP API8:2023", "Unencrypted HTTP Server URL Defined",
				fmt.Sprintf("API server '%s' uses plaintext HTTP, exposing tokens and payloads in transit.", srv.URL),
				model.SeverityHigh, srv.URL,
				"Enforce HTTPS (TLS 1.2+) for all non-local API server endpoints.")
		}
	}
	for _, sch := range spec.Schemes {
		if strings.EqualFold(sch, "http") {
			add("API-OWASP-001", "OWASP API8:2023", "Swagger Allows Plaintext HTTP Scheme",
				"Swagger specification enables 'http' scheme.",
				model.SeverityHigh, "schemes: [http]",
				"Restrict 'schemes' to ['https'] only.")
		}
	}

	// 2. Weak security schemes (HTTP Basic or API Key in query parameter)
	for name, scheme := range spec.Components.SecuritySchemes {
		if strings.EqualFold(scheme.Type, "http") && strings.EqualFold(scheme.Scheme, "basic") {
			add("API-OWASP-007", "OWASP API2:2023", "Weak HTTP Basic Authentication Scheme",
				fmt.Sprintf("Security scheme '%s' uses HTTP Basic auth instead of OAuth2/OIDC or JWT.", name),
				model.SeverityMedium, "securitySchemes."+name,
				"Migrate to OAuth 2.0 / OIDC with short-lived signed tokens.")
		}
		if strings.EqualFold(scheme.Type, "apiKey") && strings.EqualFold(scheme.In, "query") {
			add("API-OWASP-007", "OWASP API2:2023", "API Key Transmitted in Query String",
				fmt.Sprintf("Security scheme '%s' passes API key '%s' in URL query parameters, leaking it to logs and referer headers.", name, scheme.Name),
				model.SeverityHigh, "securitySchemes."+name,
				"Transmit API keys via HTTP Authorization header instead of URL query strings.")
		}
	}

	// 3. Per-endpoint checks: Missing Auth, BOLA/IDOR, BFLA (Admin), Missing Rate Limiting
	hasGlobalAuth := len(spec.Security) > 0
	for pathStr, methods := range spec.Paths {
		lowerPath := strings.ToLower(pathStr)
		isAdminPath := strings.Contains(lowerPath, "/admin") || strings.Contains(lowerPath, "/internal") || strings.Contains(lowerPath, "/debug")
		hasObjectID := strings.Contains(pathStr, "{") && strings.Contains(pathStr, "}")

		for method, op := range methods {
			m := strings.ToUpper(method)
			if m != "GET" && m != "POST" && m != "PUT" && m != "PATCH" && m != "DELETE" {
				continue
			}
			ep := m + " " + pathStr
			hasOpAuth := len(op.Security) > 0 || (hasGlobalAuth && op.Security == nil)

			if !hasOpAuth {
				if isAdminPath {
					add("API-OWASP-004", "OWASP API5:2023", "Unauthenticated Administrative Endpoint (BFLA)",
						fmt.Sprintf("Privileged endpoint '%s' defines no authentication or authorization scheme.", ep),
						model.SeverityCritical, ep,
						"Require strong authentication and strict role-based access control (RBAC) on admin routes.")
				} else if hasObjectID {
					add("API-OWASP-003", "OWASP API1:2023", "Unauthenticated Object-Level Endpoint (BOLA/IDOR Risk)",
						fmt.Sprintf("Endpoint '%s' accepts an object identifier without declared authentication.", ep),
						model.SeverityCritical, ep,
						"Enforce authentication and verify object ownership on every request.")
				} else if m == "POST" || m == "PUT" || m == "DELETE" || m == "PATCH" {
					add("API-OWASP-002", "OWASP API2:2023", "State-Changing Endpoint Without Authentication",
						fmt.Sprintf("Mutating endpoint '%s' has no security requirement defined.", ep),
						model.SeverityHigh, ep,
						"Attach a global or operation-level security requirement.")
				}
			}

			// Rate limit check (429 response or X-RateLimit header)
			hasRateLimit := false
			for code, resp := range op.Responses {
				if code == "429" {
					hasRateLimit = true
					break
				}
				for hdr := range resp.Headers {
					if strings.Contains(strings.ToLower(hdr), "ratelimit") || strings.EqualFold(hdr, "retry-after") {
						hasRateLimit = true
						break
					}
				}
			}
			if !hasRateLimit && (m == "POST" || isAdminPath) {
				add("API-OWASP-006", "OWASP API4:2023", "Missing Rate-Limiting Contract (429 / X-RateLimit)",
					fmt.Sprintf("Endpoint '%s' does not document rate-limiting responses (HTTP 429 or X-RateLimit headers).", ep),
					model.SeverityMedium, ep,
					"Enforce API gateway rate limiting and document HTTP 429 Too Many Requests responses.")
			}
		}
	}

	// 4. Sensitive data exposure in component schemas
	sensitiveFields := []string{"password", "passwordhash", "secret", "ssn", "creditcard", "privatekey"}
	for schemaName, sch := range spec.Components.Schemas {
		for prop := range sch.Properties {
			lp := strings.ToLower(strings.ReplaceAll(prop, "_", ""))
			for _, sf := range sensitiveFields {
				if lp == sf {
					add("API-OWASP-005", "OWASP API3:2023", "Sensitive Property Exposed in API Schema",
						fmt.Sprintf("Schema '%s' exposes sensitive property '%s'.", schemaName, prop),
						model.SeverityHigh, schemaName+"."+prop,
						"Remove sensitive fields from response DTOs or mask them before serialization.")
				}
			}
		}
	}

	return out
}

// probeLiveEndpoint performs a safe, read-only HEAD/GET check for security headers and TLS strength.
func probeLiveEndpoint(ctx context.Context, targetURL string, counter *int) []model.Finding {
	var out []model.Finding
	add := func(ruleID, compliance, title, desc string, sev model.Severity, rem string) {
		*counter++
		out = append(out, model.Finding{
			ID:          fmt.Sprintf("API-%04d", *counter),
			RuleID:      ruleID,
			Title:       title,
			Description: desc,
			Severity:    sev,
			Category:    "OPENAPI",
			SourceTool:  "SecForge-OpenAPI",
			Location:    model.Location{File: targetURL, Endpoint: "GET " + targetURL},
			Compliance:  compliance,
			Remediation: rem,
			Confidence:  "HIGH",
		})
	}

	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return out
	}
	resp, err := client.Do(req)
	if err != nil {
		return out
	}
	defer resp.Body.Close()

	if resp.TLS != nil && resp.TLS.Version < tls.VersionTLS12 {
		add("API-LIVE-001", "OWASP API8:2023", "Weak TLS Version Negotiated",
			"Live endpoint negotiated a TLS version older than TLS 1.2.",
			model.SeverityHigh, "Disable TLS 1.0/1.1 and enforce TLS 1.2+.")
	}
	if resp.Header.Get("X-Content-Type-Options") == "" {
		add("API-LIVE-002", "OWASP API8:2023", "Missing X-Content-Type-Options Header",
			"Response lacks 'X-Content-Type-Options: nosniff'.",
			model.SeverityLow, "Add header 'X-Content-Type-Options: nosniff'.")
	}
	if resp.Header.Get("Access-Control-Allow-Origin") == "*" {
		add("API-LIVE-003", "OWASP API8:2023", "Wildcard CORS Policy Enabled",
			"Response sends 'Access-Control-Allow-Origin: *'.",
			model.SeverityMedium, "Restrict CORS origins to an explicit allowlist.")
	}
	return out
}
