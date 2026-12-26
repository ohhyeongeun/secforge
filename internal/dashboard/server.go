package dashboard

import (
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"

	"github.com/ohhyeongeun/secforge/internal/model"
	"github.com/ohhyeongeun/secforge/internal/sarif"
)

//go:embed static/index.html
var staticFS embed.FS

// Server serves the embedded unified security dashboard and JSON/SARIF APIs.
type Server struct {
	mu     sync.RWMutex
	report *model.ScanReport
}

// NewServer creates a dashboard server initialized with a ScanReport.
func NewServer(report *model.ScanReport) *Server {
	return &Server{report: report}
}

// Handler returns the HTTP handler for the dashboard and APIs (testable via httptest).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/report", s.handleReport)
	mux.HandleFunc("/api/export-sarif", s.handleExportSARIF)
	mux.HandleFunc("/api/import-sarif", s.handleImportSARIF)
	return mux
}

// ListenAndServe starts the dashboard web server on addr (e.g. "127.0.0.1:8080").
func (s *Server) ListenAndServe(addr string) error {
	fmt.Printf("SecForge Unified Dashboard running at http://%s\n", addr)
	return http.ListenAndServe(addr, s.Handler())
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		http.Error(w, "dashboard asset missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(s.report)
}

func (s *Server) handleExportSARIF(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	doc := sarif.Export(s.report)
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/sarif+json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="secforge-report.sarif.json"`)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(doc)
}

func (s *Server) handleImportSARIF(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 10<<20)) // 10 MB cap
	if err != nil {
		http.Error(w, "failed to read body", http.StatusBadRequest)
		return
	}
	imported, err := sarif.ImportBytes(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	s.report.Findings = append(s.report.Findings, imported...)
	s.report.ComputeSummary(s.report.Summary.EnginesRun)
	updated := s.report
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"imported": len(imported),
		"report":   updated,
	})
}
