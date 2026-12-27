package engine_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/ohhyeongeun/secforge/internal/dashboard"
	"github.com/ohhyeongeun/secforge/internal/engine"
	"github.com/ohhyeongeun/secforge/internal/engine/iac"
	"github.com/ohhyeongeun/secforge/internal/engine/kisa"
	"github.com/ohhyeongeun/secforge/internal/engine/openapi"
	"github.com/ohhyeongeun/secforge/internal/engine/sast"
	"github.com/ohhyeongeun/secforge/internal/sarif"
)

func TestFullPlatformEndToEnd(t *testing.T) {
	testbedDir := filepath.Join("..", "..", "testbed")
	if _, err := os.Stat(testbedDir); err != nil {
		t.Fatalf("testbed directory not found: %v", err)
	}

	orch := engine.NewOrchestrator(
		sast.New(),
		kisa.New(),
		iac.New(),
		openapi.New(),
	)

	report, errs := orch.Run(context.Background(), engine.ScanConfig{
		TargetDir: testbedDir,
	}, nil)
	if len(errs) > 0 {
		t.Fatalf("unexpected engine errors: %v", errs)
	}

	// Verify every single engine detected vulnerabilities in the testbed
	for _, cat := range []string{"SAST", "KISA", "IAC", "OPENAPI"} {
		if report.Summary.ByCategory[cat] == 0 {
			t.Errorf("expected findings for category %s, got 0", cat)
		}
	}

	// Verify SARIF 2.1.0 Export -> Import round-trip
	sarifDoc := sarif.Export(report)
	if sarifDoc.Version != "2.1.0" || len(sarifDoc.Runs) != 1 {
		t.Fatalf("invalid SARIF export structure")
	}
	if len(sarifDoc.Runs[0].Results) != len(report.Findings) {
		t.Errorf("SARIF results count (%d) != findings count (%d)", len(sarifDoc.Runs[0].Results), len(report.Findings))
	}

	// Verify external SARIF import (Trivy sample)
	trivyPath := filepath.Join(testbedDir, "external-sarif", "trivy-sample.sarif.json")
	extFindings, err := sarif.ImportFile(trivyPath)
	if err != nil {
		t.Fatalf("failed to import Trivy SARIF: %v", err)
	}
	if len(extFindings) != 2 {
		t.Errorf("expected 2 Trivy findings, got %d", len(extFindings))
	}

	// Verify embedded dashboard HTTP endpoints
	srv := dashboard.NewServer(report)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/report")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/report failed: %v", err)
	}
	resp.Body.Close()

	trivyBytes, _ := os.ReadFile(trivyPath)
	postResp, err := http.Post(ts.URL+"/api/import-sarif", "application/json", bytes.NewReader(trivyBytes))
	if err != nil || postResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/import-sarif failed: %v", err)
	}
	defer postResp.Body.Close()

	var importResult struct {
		Imported int `json:"imported"`
	}
	if err := json.NewDecoder(postResp.Body).Decode(&importResult); err != nil {
		t.Fatalf("failed to decode import response: %v", err)
	}
	if importResult.Imported != 2 {
		t.Errorf("expected dashboard to import 2 external findings, got %d", importResult.Imported)
	}
}

func TestDockerfileGoDisambiguation(t *testing.T) {
	dir := t.TempDir()
	for _, test := range []struct {
		content string
		want    bool
	}{
		{"// parser source\npackage parser\n", false},
		{"FROM golang:1.22\n", true},
	} {
		if err := os.WriteFile(filepath.Join(dir, "Dockerfile.go"), []byte(test.content), 0600); err != nil {
			t.Fatal(err)
		}
		findings, err := iac.New().Scan(context.Background(), engine.ScanConfig{TargetDir: dir})
		if err != nil || (len(findings) > 0) != test.want {
			t.Fatalf("input %q: findings=%v, err=%v", test.content, findings, err)
		}
	}
}
