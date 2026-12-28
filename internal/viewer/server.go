package viewer

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"caly/internal/core"
)

type RunMeta struct {
	ID        string         `json:"id"`
	Slug      string         `json:"slug"`
	Timestamp string         `json:"timestamp"`
	StartedAt string         `json:"started_at"`
	Targets   []string       `json:"targets"`
	Summary   map[string]int `json:"summary"`
	Score     int            `json:"score"`
	Grade     string         `json:"grade"`
	HasPDF    bool           `json:"has_pdf"`
	HasHTML   bool           `json:"has_html"`
	HasSARIF  bool           `json:"has_sarif"`
}

var allowedDownloads = map[string]string{
	"report.json":  "application/json",
	"report.pdf":   "application/pdf",
	"report.html":  "text/html; charset=utf-8",
	"report.sarif": "application/json",
}

func isSafeRunID(id string) bool {
	if id == "" || strings.Contains(id, "..") || strings.ContainsAny(id, `/\`) {
		return false
	}
	return true
}

func ListRuns(reportDir string) ([]RunMeta, error) {
	entries, err := os.ReadDir(reportDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []RunMeta{}, nil
		}
		return nil, err
	}

	runs := make([]RunMeta, 0)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		id := entry.Name()
		slug, ts, ok := strings.Cut(id, ",")
		if !ok {
			slug = id
			ts = ""
		}
		dirPath := filepath.Join(reportDir, id)
		rep, err := core.LoadReportFile(filepath.Join(dirPath, "report.json"))
		if err != nil {
			continue
		}
		score, grade := rep.Score()
		_, pdfErr := os.Stat(filepath.Join(dirPath, "report.pdf"))
		_, htmlErr := os.Stat(filepath.Join(dirPath, "report.html"))
		_, sarifErr := os.Stat(filepath.Join(dirPath, "report.sarif"))

		runs = append(runs, RunMeta{
			ID:        id,
			Slug:      slug,
			Timestamp: ts,
			StartedAt: rep.StartedAt,
			Targets:   rep.Targets,
			Summary:   rep.ComputeSummary(),
			Score:     score,
			Grade:     grade,
			HasPDF:    pdfErr == nil,
			HasHTML:   htmlErr == nil,
			HasSARIF:  sarifErr == nil,
		})
	}

	// newest runs first
	sort.Slice(runs, func(i, j int) bool {
		if runs[i].Timestamp != runs[j].Timestamp {
			return runs[i].Timestamp > runs[j].Timestamp
		}
		return runs[i].ID > runs[j].ID
	})
	return runs, nil
}

func NewHandler(reportDir string) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(dashboardHTML))
	})

	mux.HandleFunc("/api/runs", func(w http.ResponseWriter, r *http.Request) {
		runs, err := ListRuns(reportDir)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSONResp(w, runs)
	})

	mux.HandleFunc("/api/run", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if !isSafeRunID(id) {
			http.Error(w, "invalid run id", http.StatusBadRequest)
			return
		}
		rep, err := core.LoadReportFile(filepath.Join(reportDir, id, "report.json"))
		if err != nil {
			http.Error(w, "report not found", http.StatusNotFound)
			return
		}
		score, grade := rep.Score()
		payload := map[string]any{
			"id":     id,
			"score":  score,
			"grade":  grade,
			"report": rep,
		}
		writeJSONResp(w, payload)
	})

	mux.HandleFunc("/api/diff", func(w http.ResponseWriter, r *http.Request) {
		oldID := r.URL.Query().Get("old")
		newID := r.URL.Query().Get("new")
		if !isSafeRunID(oldID) || !isSafeRunID(newID) {
			http.Error(w, "invalid run id", http.StatusBadRequest)
			return
		}
		oldRep, err := core.LoadReportFile(filepath.Join(reportDir, oldID, "report.json"))
		if err != nil {
			http.Error(w, "old report not found", http.StatusNotFound)
			return
		}
		newRep, err := core.LoadReportFile(filepath.Join(reportDir, newID, "report.json"))
		if err != nil {
			http.Error(w, "new report not found", http.StatusNotFound)
			return
		}
		diff := core.DiffReports(oldRep, newRep)
		diff.OldPath = oldID
		diff.NewPath = newID
		writeJSONResp(w, diff)
	})

	mux.HandleFunc("/files/", func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(r.URL.Path, "/files/")
		id, filename, ok := strings.Cut(rel, "/")
		if !ok || !isSafeRunID(id) {
			http.NotFound(w, r)
			return
		}
		ctype, allowed := allowedDownloads[filename]
		if !allowed {
			http.NotFound(w, r)
			return
		}
		fullPath := filepath.Join(reportDir, id, filename)
		if _, err := os.Stat(fullPath); err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", ctype)
		http.ServeFile(w, r, fullPath)
	})

	return mux
}

func writeJSONResp(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func OpenBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

func Serve(reportDir, host string, port int, openBrowser bool) error {
	addr := fmt.Sprintf("%s:%d", host, port)
	url := fmt.Sprintf("http://%s", addr)
	fmt.Printf("caly local viewer running at %s (reading %s)\n", url, reportDir)
	fmt.Println("Press Ctrl+C to stop.")
	if openBrowser {
		OpenBrowser(url)
	}
	return http.ListenAndServe(addr, NewHandler(reportDir))
}

//go:embed dashboard.html
var dashboardHTML string
