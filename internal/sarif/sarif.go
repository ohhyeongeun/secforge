package sarif

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ohhyeongeun/secforge/internal/model"
)

const (
	SchemaURI = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
	Version   = "2.1.0"
)

// Log represents a SARIF 2.1.0 document compatible with GitHub Code Scanning.
type Log struct {
	Schema  string `json:"$schema,omitempty"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

type Tool struct {
	Driver Driver `json:"driver"`
}

type Driver struct {
	Name           string `json:"name"`
	Version        string `json:"version,omitempty"`
	InformationURI string `json:"informationUri,omitempty"`
	Rules          []Rule `json:"rules,omitempty"`
}

type Rule struct {
	ID               string            `json:"id"`
	Name             string            `json:"name,omitempty"`
	ShortDescription *Message          `json:"shortDescription,omitempty"`
	FullDescription  *Message          `json:"fullDescription,omitempty"`
	Help             *Message          `json:"help,omitempty"`
	Properties       map[string]any    `json:"properties,omitempty"`
}

type Result struct {
	RuleID     string         `json:"ruleId"`
	Level      string         `json:"level,omitempty"` // error, warning, note
	Message    Message        `json:"message"`
	Locations  []Location     `json:"locations,omitempty"`
	Properties map[string]any `json:"properties,omitempty"`
}

type Message struct {
	Text string `json:"text"`
}

type Location struct {
	PhysicalLocation *PhysicalLocation `json:"physicalLocation,omitempty"`
}

type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region,omitempty"`
}

type ArtifactLocation struct {
	URI string `json:"uri"`
}

type Region struct {
	StartLine int      `json:"startLine,omitempty"`
	EndLine   int      `json:"endLine,omitempty"`
	Snippet   *Message `json:"snippet,omitempty"`
}

func severityToSARIFLevel(s model.Severity) string {
	switch s {
	case model.SeverityCritical, model.SeverityHigh:
		return "error"
	case model.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func severityToSecurityScore(s model.Severity) string {
	switch s {
	case model.SeverityCritical:
		return "9.5"
	case model.SeverityHigh:
		return "8.0"
	case model.SeverityMedium:
		return "5.5"
	case model.SeverityLow:
		return "3.0"
	default:
		return "1.0"
	}
}

// Export converts a unified SecForge ScanReport into a SARIF 2.1.0 document.
func Export(report *model.ScanReport) Log {
	ruleMap := make(map[string]Rule)
	results := make([]Result, 0, len(report.Findings))

	for _, f := range report.Findings {
		if _, exists := ruleMap[f.RuleID]; !exists {
			tags := []string{"security", strings.ToLower(f.Category)}
			if f.CWE != "" {
				tags = append(tags, "external/cwe/"+strings.ToLower(f.CWE))
			}
			if f.Compliance != "" {
				tags = append(tags, f.Compliance)
			}
			ruleMap[f.RuleID] = Rule{
				ID:               f.RuleID,
				Name:             f.Title,
				ShortDescription: &Message{Text: f.Title},
				FullDescription:  &Message{Text: f.Description},
				Help:             &Message{Text: f.Remediation},
				Properties: map[string]any{
					"tags":              tags,
					"security-severity": severityToSecurityScore(f.Severity),
					"precision":         strings.ToLower(f.Confidence),
				},
			}
		}

		uri := filepath.ToSlash(f.Location.File)
		if uri == "" {
			uri = report.Target
		}
		loc := Location{
			PhysicalLocation: &PhysicalLocation{
				ArtifactLocation: ArtifactLocation{URI: uri},
			},
		}
		if f.Location.StartLine > 0 {
			reg := &Region{
				StartLine: f.Location.StartLine,
				EndLine:   f.Location.EndLine,
			}
			if reg.EndLine < reg.StartLine {
				reg.EndLine = reg.StartLine
			}
			if f.Location.Snippet != "" {
				reg.Snippet = &Message{Text: f.Location.Snippet}
			}
			loc.PhysicalLocation.Region = reg
		}

		results = append(results, Result{
			RuleID:    f.RuleID,
			Level:     severityToSARIFLevel(f.Severity),
			Message:   Message{Text: fmt.Sprintf("[%s] %s — %s", f.Severity, f.Title, f.Description)},
			Locations: []Location{loc},
			Properties: map[string]any{
				"severity":    string(f.Severity),
				"category":    f.Category,
				"source_tool": f.SourceTool,
				"compliance":  f.Compliance,
				"cwe":         f.CWE,
			},
		})
	}

	rules := make([]Rule, 0, len(ruleMap))
	for _, r := range ruleMap {
		rules = append(rules, r)
	}

	return Log{
		Schema:  SchemaURI,
		Version: Version,
		Runs: []Run{
			{
				Tool: Tool{
					Driver: Driver{
						Name:           report.ToolName,
						Version:        report.ToolVersion,
						InformationURI: "https://github.com/ohhyeongeun/secforge",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}
}

// WriteFile writes a ScanReport as formatted SARIF 2.1.0 JSON.
func WriteFile(path string, report *model.ScanReport) error {
	doc := Export(report)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

// ImportBytes parses an external SARIF 2.1.0 report (from Trivy, Semgrep, Bandit, Nuclei, Gitleaks, CodeQL, etc.)
// into unified SecForge findings so they appear seamlessly in the dashboard and aggregated reports.
func ImportBytes(data []byte) ([]model.Finding, error) {
	var doc Log
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid SARIF JSON: %w", err)
	}

	var findings []model.Finding
	for runIdx, run := range doc.Runs {
		toolName := run.Tool.Driver.Name
		if toolName == "" {
			toolName = fmt.Sprintf("ExternalTool-%d", runIdx+1)
		}

		ruleLookup := make(map[string]Rule)
		for _, r := range run.Tool.Driver.Rules {
			ruleLookup[r.ID] = r
		}

		for idx, res := range run.Results {
			rule := ruleLookup[res.RuleID]
			title := res.RuleID
			if rule.ShortDescription != nil && rule.ShortDescription.Text != "" {
				title = rule.ShortDescription.Text
			} else if rule.Name != "" {
				title = rule.Name
			}

			remediation := "Review the external scanner advisory and apply the recommended patch or configuration fix."
			if rule.Help != nil && rule.Help.Text != "" {
				remediation = rule.Help.Text
			}

			sev := inferSeverity(res, rule)

			loc := model.Location{}
			if len(res.Locations) > 0 && res.Locations[0].PhysicalLocation != nil {
				pl := res.Locations[0].PhysicalLocation
				loc.File = pl.ArtifactLocation.URI
				if pl.Region != nil {
					loc.StartLine = pl.Region.StartLine
					loc.EndLine = pl.Region.EndLine
					if pl.Region.Snippet != nil {
						loc.Snippet = pl.Region.Snippet.Text
					}
				}
			}

			findings = append(findings, model.Finding{
				ID:          fmt.Sprintf("EXT-%s-%d", strings.ToUpper(sanitizeID(toolName)), idx+1),
				RuleID:      res.RuleID,
				Title:       title,
				Description: res.Message.Text,
				Severity:    sev,
				Category:    "EXTERNAL",
				SourceTool:  toolName,
				Location:    loc,
				Remediation: remediation,
				Confidence:  "HIGH",
			})
		}
	}
	return findings, nil
}

// ImportFile reads a SARIF file from disk and converts its results into unified findings.
func ImportFile(path string) ([]model.Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ImportBytes(data)
}

func inferSeverity(res Result, rule Rule) model.Severity {
	if res.Properties != nil {
		if raw, ok := res.Properties["severity"].(string); ok && raw != "" {
			return model.ParseSeverity(raw)
		}
	}
	if rule.Properties != nil {
		if raw, ok := rule.Properties["security-severity"].(string); ok {
			var score float64
			if _, err := fmt.Sscanf(raw, "%f", &score); err == nil {
				switch {
				case score >= 9.0:
					return model.SeverityCritical
				case score >= 7.0:
					return model.SeverityHigh
				case score >= 4.0:
					return model.SeverityMedium
				case score > 0:
					return model.SeverityLow
				}
			}
		}
	}
	return model.ParseSeverity(res.Level)
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "SARIF"
	}
	return b.String()
}
