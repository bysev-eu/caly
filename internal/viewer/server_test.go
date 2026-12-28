package viewer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestViewerAPIAndPathSafety(t *testing.T) {
	dir := t.TempDir()
	run1 := filepath.Join(dir, "example.com,2026-12-27_14-00-00")
	_ = os.MkdirAll(run1, 0o755)
	_ = os.WriteFile(filepath.Join(run1, "report.json"), []byte(`{"started_at":"2026-12-27T14:00:00Z","targets":["example.com"],"results":[]}`), 0o644)

	handler := NewHandler(dir)

	// list runs
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/runs", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var runs []RunMeta
	if err := json.Unmarshal(rec.Body.Bytes(), &runs); err != nil || len(runs) != 1 {
		t.Fatalf("unexpected runs payload: %+v (%v)", runs, err)
	}

	// reject path traversal
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/run?id=../secret", nil))
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on path traversal, got %d", rec2.Code)
	}
}
