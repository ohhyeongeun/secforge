package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/ohhyeongeun/secforge/internal/dashboard"
	"github.com/ohhyeongeun/secforge/internal/engine"
	"github.com/ohhyeongeun/secforge/internal/engine/iac"
	"github.com/ohhyeongeun/secforge/internal/engine/kisa"
	"github.com/ohhyeongeun/secforge/internal/engine/openapi"
	"github.com/ohhyeongeun/secforge/internal/engine/sast"
	"github.com/ohhyeongeun/secforge/internal/model"
	"github.com/ohhyeongeun/secforge/internal/sarif"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "scan":
		runScan(os.Args[2:])
	case "dashboard":
		runDashboard(os.Args[2:])
	case "engines":
		listEngines()
	case "version", "-v", "--version":
		fmt.Printf("SecForge v%s\n", version)
	default:
		printUsage()
		os.Exit(1)
	}
}

func newOrchestrator() *engine.Orchestrator {
	return engine.NewOrchestrator(
		sast.New(),
		kisa.New(),
		iac.New(),
		openapi.New(),
	)
}

func runScan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	target := fs.String("target", ".", "Directory to scan")
	enginesFlag := fs.String("engines", "all", "Comma-separated engines: all,sast,kisa,iac,openapi")
	sarifOut := fs.String("sarif-out", "", "Write SARIF 2.1.0 report to file")
	jsonOut := fs.String("json-out", "", "Write unified JSON report to file")
	importSARIF := fs.String("import-sarif", "", "Comma-separated external SARIF files (Trivy, Semgrep, Nuclei, Bandit)")
	liveURL := fs.String("live-url", "", "Optional live HTTP/HTTPS URL for safe header/TLS probing")
	liveHost := fs.Bool("live-host", false, "On Linux, also audit live /etc configs for KISA compliance")
	failOn := fs.String("fail-on", "", "Exit code 2 if findings at or above severity exist (CRITICAL,HIGH,MEDIUM,LOW)")
	serveAddr := fs.String("serve", "", "Optionally launch the unified web dashboard after scan (e.g. 127.0.0.1:8080)")
	_ = fs.Parse(args)

	report := executeScan(*target, *enginesFlag, *importSARIF, *liveURL, *liveHost)

	printCLISummary(report)

	if *sarifOut != "" {
		if err := sarif.WriteFile(*sarifOut, report); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing SARIF: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("SARIF 2.1.0 report written to: %s\n", *sarifOut)
	}

	if *jsonOut != "" {
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error marshaling JSON: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*jsonOut, data, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing JSON: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("JSON report written to: %s\n", *jsonOut)
	}

	if *serveAddr != "" {
		srv := dashboard.NewServer(report)
		if err := srv.ListenAndServe(*serveAddr); err != nil {
			fmt.Fprintf(os.Stderr, "Dashboard error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if *failOn != "" {
		threshold := model.ParseSeverity(*failOn).Rank()
		for _, f := range report.Findings {
			if f.Severity.Rank() >= threshold {
				fmt.Fprintf(os.Stderr, "CI Gate failed: found %s severity issue (%s)\n", f.Severity, f.RuleID)
				os.Exit(2)
			}
		}
	}
}

func runDashboard(args []string) {
	fs := flag.NewFlagSet("dashboard", flag.ExitOnError)
	target := fs.String("target", ".", "Directory to scan before starting dashboard")
	enginesFlag := fs.String("engines", "all", "Comma-separated engines: all,sast,kisa,iac,openapi")
	importSARIF := fs.String("import-sarif", "", "Comma-separated external SARIF files to pre-load")
	addr := fs.String("addr", "127.0.0.1:8080", "Address to bind the web dashboard")
	_ = fs.Parse(args)

	report := executeScan(*target, *enginesFlag, *importSARIF, "", false)
	printCLISummary(report)

	srv := dashboard.NewServer(report)
	if err := srv.ListenAndServe(*addr); err != nil {
		fmt.Fprintf(os.Stderr, "Dashboard error: %v\n", err)
		os.Exit(1)
	}
}

func executeScan(target, enginesFlag, importSARIF, liveURL string, liveHost bool) *model.ScanReport {
	selected := make(map[string]bool)
	if enginesFlag != "" && !strings.EqualFold(enginesFlag, "all") {
		for _, part := range strings.Split(enginesFlag, ",") {
			p := strings.TrimSpace(strings.ToLower(part))
			if p != "" {
				selected[p] = true
			}
		}
	}

	orch := newOrchestrator()
	report, errs := orch.Run(context.Background(), engine.ScanConfig{
		TargetDir:   target,
		LiveURL:     liveURL,
		IncludeLive: liveHost,
	}, selected)
	for _, err := range errs {
		fmt.Fprintf(os.Stderr, "Warning: %v\n", err)
	}

	if importSARIF != "" {
		for _, path := range strings.Split(importSARIF, ",") {
			p := strings.TrimSpace(path)
			if p == "" {
				continue
			}
			extFindings, err := sarif.ImportFile(p)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Warning: failed to import SARIF '%s': %v\n", p, err)
				continue
			}
			report.Findings = append(report.Findings, extFindings...)
		}
		report.ComputeSummary(report.Summary.EnginesRun)
	}
	return report
}

func printCLISummary(r *model.ScanReport) {
	fmt.Println("============================================================")
	fmt.Printf(" SecForge v%s — Unified Security Assessment Report\n", r.ToolVersion)
	fmt.Println("============================================================")
	fmt.Printf(" Target         : %s\n", r.Target)
	fmt.Printf(" Engines Run    : %s\n", strings.Join(r.Summary.EnginesRun, ", "))
	if len(r.Summary.ExternalTools) > 0 {
		fmt.Printf(" External Tools : %s\n", strings.Join(r.Summary.ExternalTools, ", "))
	}
	fmt.Printf(" Security Score : %d/100 (Grade %s)\n", r.Summary.SecurityScore, r.Summary.Grade)
	fmt.Printf(" Findings       : %d total (CRIT:%d HIGH:%d MED:%d LOW:%d INFO:%d)\n",
		r.Summary.TotalFindings,
		r.Summary.BySeverity["CRITICAL"],
		r.Summary.BySeverity["HIGH"],
		r.Summary.BySeverity["MEDIUM"],
		r.Summary.BySeverity["LOW"],
		r.Summary.BySeverity["INFO"],
	)
	fmt.Println("------------------------------------------------------------")
	for _, f := range r.Findings {
		loc := f.Location.File
		if f.Location.StartLine > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Location.StartLine)
		} else if f.Location.Endpoint != "" {
			loc = fmt.Sprintf("%s (%s)", loc, f.Location.Endpoint)
		}
		fmt.Printf(" [%-8s] %-14s | %-12s | %s\n", f.Severity, f.RuleID, f.SourceTool, f.Title)
		fmt.Printf("            -> %s\n", loc)
	}
	fmt.Println("============================================================")
}

func listEngines() {
	orch := newOrchestrator()
	fmt.Println("Available SecForge Native Engines:")
	for _, e := range orch.Engines() {
		fmt.Printf("  %-10s (%s) — %s\n", e.Name(), e.Category(), e.Description())
	}
}

func printUsage() {
	fmt.Println(`SecForge — Unified Open-Source Security Scanner & SARIF Hub (Go)

Usage:
  secforge scan [flags]       Run native security engines and output CLI/JSON/SARIF reports
  secforge dashboard [flags]  Scan target and start the embedded web dashboard
  secforge engines            List built-in native security engines
  secforge version            Show version

Examples:
  secforge scan --target ./testbed --sarif-out report.sarif.json
  secforge scan --target ./testbed --import-sarif ./testbed/external-sarif/trivy-sample.sarif.json --serve 127.0.0.1:8080
  secforge dashboard --target ./testbed --addr 127.0.0.1:8080`)
}
