package model

import (
	"sort"
	"strings"
	"time"
)

// Severity represents the normalized risk level of a security finding.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// SeverityRank returns a numeric weight for sorting (higher = more severe).
func (s Severity) Rank() int {
	switch strings.ToUpper(string(s)) {
	case "CRITICAL":
		return 5
	case "HIGH":
		return 4
	case "MEDIUM":
		return 3
	case "LOW":
		return 2
	default:
		return 1
	}
}

// ParseSeverity normalizes severity strings from native engines or external SARIF tools.
func ParseSeverity(raw string) Severity {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL", "CRIT":
		return SeverityCritical
	case "HIGH", "ERROR":
		return SeverityHigh
	case "MEDIUM", "MODERATE", "WARNING", "WARN":
		return SeverityMedium
	case "LOW":
		return SeverityLow
	default:
		return SeverityInfo
	}
}

// Location pinpoints where a finding occurred.
type Location struct {
	File      string `json:"file"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
	Snippet   string `json:"snippet,omitempty"`
	Endpoint  string `json:"endpoint,omitempty"`
}

// Finding is the unified vulnerability/misconfiguration schema across all native engines and external SARIF tools.
type Finding struct {
	ID          string            `json:"id"`
	RuleID      string            `json:"rule_id"`
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Severity    Severity          `json:"severity"`
	Category    string            `json:"category"` // SAST, KISA, IAC, OPENAPI, EXTERNAL
	SourceTool  string            `json:"source_tool"`
	Location    Location          `json:"location"`
	CWE         string            `json:"cwe,omitempty"`
	Compliance  string            `json:"compliance,omitempty"` // e.g. KISA U-01, CIS 4.1, OWASP API1:2023
	Remediation string            `json:"remediation"`
	Confidence  string            `json:"confidence,omitempty"` // HIGH, MEDIUM, LOW
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// Summary aggregates metrics for CLI reporting and the web dashboard.
type Summary struct {
	TotalFindings  int            `json:"total_findings"`
	SecurityScore  int            `json:"security_score"` // 0-100
	Grade          string         `json:"grade"`          // A, B, C, D, F
	BySeverity     map[string]int `json:"by_severity"`
	ByCategory     map[string]int `json:"by_category"`
	BySourceTool   map[string]int `json:"by_source_tool"`
	EnginesRun     []string       `json:"engines_run"`
	ExternalTools  []string       `json:"external_tools,omitempty"`
}

// ScanReport is the top-level artifact produced by SecForge.
type ScanReport struct {
	ToolName    string    `json:"tool_name"`
	ToolVersion string    `json:"tool_version"`
	Target      string    `json:"target"`
	Timestamp   time.Time `json:"timestamp"`
	DurationMs  int64     `json:"duration_ms"`
	Summary     Summary   `json:"summary"`
	Findings    []Finding `json:"findings"`
}

// ComputeSummary recalculates report statistics, sorts findings by severity, and derives a 0-100 security score.
func (r *ScanReport) ComputeSummary(enginesRun []string) {
	bySev := map[string]int{
		string(SeverityCritical): 0,
		string(SeverityHigh):     0,
		string(SeverityMedium):   0,
		string(SeverityLow):      0,
		string(SeverityInfo):     0,
	}
	byCat := make(map[string]int)
	byTool := make(map[string]int)
	extSet := make(map[string]struct{})

	// Sort findings: highest severity first, then category, then file, then line.
	sort.SliceStable(r.Findings, func(i, j int) bool {
		ri, rj := r.Findings[i].Severity.Rank(), r.Findings[j].Severity.Rank()
		if ri != rj {
			return ri > rj
		}
		if r.Findings[i].Category != r.Findings[j].Category {
			return r.Findings[i].Category < r.Findings[j].Category
		}
		if r.Findings[i].Location.File != r.Findings[j].Location.File {
			return r.Findings[i].Location.File < r.Findings[j].Location.File
		}
		return r.Findings[i].Location.StartLine < r.Findings[j].Location.StartLine
	})

	penalty := 0
	for _, f := range r.Findings {
		bySev[string(f.Severity)]++
		byCat[f.Category]++
		byTool[f.SourceTool]++
		if !strings.HasPrefix(strings.ToLower(f.SourceTool), "secforge") {
			extSet[f.SourceTool] = struct{}{}
		}
		switch f.Severity {
		case SeverityCritical:
			penalty += 15
		case SeverityHigh:
			penalty += 8
		case SeverityMedium:
			penalty += 3
		case SeverityLow:
			penalty += 1
		}
	}

	score := 100 - penalty
	if score < 0 {
		score = 0
	}

	grade := "A"
	switch {
	case score >= 90:
		grade = "A"
	case score >= 75:
		grade = "B"
	case score >= 60:
		grade = "C"
	case score >= 40:
		grade = "D"
	default:
		grade = "F"
	}

	extTools := make([]string, 0, len(extSet))
	for t := range extSet {
		extTools = append(extTools, t)
	}
	sort.Strings(extTools)

	r.Summary = Summary{
		TotalFindings: len(r.Findings),
		SecurityScore: score,
		Grade:         grade,
		BySeverity:    bySev,
		ByCategory:    byCat,
		BySourceTool:  byTool,
		EnginesRun:    enginesRun,
		ExternalTools: extTools,
	}
}
