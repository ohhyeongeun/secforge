package engine

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/ohhyeongeun/secforge/internal/model"
)

// ScanConfig holds parameters passed to every security engine.
type ScanConfig struct {
	TargetDir   string
	LiveURL     string // Optional target URL for safe HTTP/TLS header probing (OpenAPI engine)
	IncludeLive bool   // If true and on Linux, KISA engine also audits live /etc
}

// Engine is the plugin interface implemented by every SecForge native analyzer.
type Engine interface {
	Name() string
	Category() string
	Description() string
	Scan(ctx context.Context, cfg ScanConfig) ([]model.Finding, error)
}

// Orchestrator runs multiple engines concurrently and aggregates results into a unified ScanReport.
type Orchestrator struct {
	engines []Engine
}

// NewOrchestrator creates an Orchestrator with the given engines.
func NewOrchestrator(engines ...Engine) *Orchestrator {
	return &Orchestrator{engines: engines}
}

// Engines returns the registered engines.
func (o *Orchestrator) Engines() []Engine {
	return o.engines
}

// Run executes all selected engines in parallel and returns a consolidated ScanReport.
func (o *Orchestrator) Run(ctx context.Context, cfg ScanConfig, selected map[string]bool) (*model.ScanReport, []error) {
	start := time.Now()

	var (
		wg          sync.WaitGroup
		mu          sync.Mutex
		allFindings []model.Finding
		errs        []error
		enginesRun  []string
	)

	for _, eng := range o.engines {
		if len(selected) > 0 && !selected[eng.Name()] {
			continue
		}
		enginesRun = append(enginesRun, eng.Name())
		wg.Add(1)
		go func(e Engine) {
			defer wg.Done()
			findings, err := e.Scan(ctx, cfg)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, fmt.Errorf("[%s] %w", e.Name(), err))
				return
			}
			allFindings = append(allFindings, findings...)
		}(eng)
	}

	wg.Wait()

	report := &model.ScanReport{
		ToolName:    "SecForge",
		ToolVersion: "0.1.0",
		Target:      cfg.TargetDir,
		Timestamp:   time.Now().UTC(),
		DurationMs:  time.Since(start).Milliseconds(),
		Findings:    allFindings,
	}
	report.ComputeSummary(enginesRun)
	return report, errs
}
