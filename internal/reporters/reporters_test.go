package reporters

import (
	"encoding/json"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"caly/internal/core"
)

func TestReportPathsAndWriters(t *testing.T) {
	target, _ := core.ParseTarget("https://example.com")
	ts := FormatTimestamp(time.Date(2026, 12, 27, 14, 30, 5, 0, time.UTC))
	if ts != "2026-12-27_14-30-05" {
		t.Fatalf("unexpected timestamp: %s", ts)
	}

	dir := t.TempDir()
	runDir := BuildReportDir(filepath.Join(dir, "report"), target, ts)
	expected := filepath.Join(dir, "report", "example.com,2026-12-27_14-30-05")
	if runDir != expected {
		t.Fatalf("expected %s, got %s", expected, runDir)
	}

	rep := core.NewAuditReport([]string{target.Raw})
	rep.Results = append(rep.Results, core.ModuleResult{
		Module: "http_headers",
		Target: target.Raw,
		Status: "ok",
		Findings: []core.Finding{{
			Module:   "http_headers",
			RuleID:   "HTTP-001",
			Title:    "Missing header",
			Severity: core.SeverityMedium,
			Target:   target.Raw,
			Detail:   "HSTS missing",
		}},
	})

	jsonPath := ResolveOutputPath(runDir, "report.json")
	htmlPath := ResolveOutputPath(runDir, "report.html")
	sarifPath := ResolveOutputPath(runDir, "report.sarif")

	if err := WriteJSON(rep, jsonPath); err != nil {
		t.Fatalf("WriteJSON failed: %v", err)
	}
	if err := WriteHTML(rep, htmlPath); err != nil {
		t.Fatalf("WriteHTML failed: %v", err)
	}
	if err := WriteSARIF(rep, sarifPath); err != nil {
		t.Fatalf("WriteSARIF failed: %v", err)
	}

	sarifRaw, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatalf("read sarif failed: %v", err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(sarifRaw, &sarif); err != nil || sarif["version"] != "2.1.0" {
		t.Fatalf("invalid sarif output: %v", err)
	}
}

func TestLiveProgressFormatAndTableAlignment(t *testing.T) {
	var buf bytes.Buffer
	p := &LiveProgress{
		w:        &buf,
		enabled:  true,
		interval: 40 * time.Millisecond,
		active:   make(map[string]activeTask),
		stopCh:   make(chan struct{}),
	}

	start := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
	p.active["https://example.com|port_scan"] = activeTask{
		module: "port_scan",
		target: "https://example.com",
		start:  start,
	}
	p.active["https://example.com|tls_check"] = activeTask{
		module: "tls_check",
		target: "https://example.com",
		start:  start,
	}
	p.order = []string{"https://example.com|port_scan", "https://example.com|tls_check"}
	p.completed = 1
	p.total = 4

	line := p.formatLine(start.Add(125 * time.Millisecond))
	expected := "current task: port_scan 125ms (https://example.com) (+1 running) [1/4]"
	if line != expected {
		t.Fatalf("expected %q, got %q", expected, line)
	}

	// verify ansi-stripped column alignment in RenderTerminal
	rep := core.NewAuditReport([]string{"https://example.com"})
	rep.Results = []core.ModuleResult{
		{Module: "dns_mail", Target: "https://example.com", Status: "ok", DurationMS: 90, Findings: []core.Finding{}},
		{Module: "subdomains", Target: "https://example.com", Status: "skipped", SkipReason: "already checked for example.com", DurationMS: 0, Findings: []core.Finding{}},
	}
	var out bytes.Buffer
	RenderTerminal(&out, rep)
	lines := strings.Split(out.String(), "\n")
	var headerIdx, okIdx, skipIdx int
	for _, l := range lines {
		clean := ansiEscapeRe.ReplaceAllString(l, "")
		if strings.HasPrefix(clean, "TARGET") {
			headerIdx = strings.Index(clean, "FINDINGS")
		}
		if strings.Contains(clean, "dns_mail") {
			okIdx = strings.Index(clean, "0  ")
		}
		if strings.Contains(clean, "subdomains") {
			skipIdx = strings.Index(clean, "0  ")
		}
	}
	if headerIdx == 0 || okIdx != headerIdx || skipIdx != headerIdx {
		t.Fatalf("misaligned FINDINGS column: header=%d ok=%d skip=%d\n%s", headerIdx, okIdx, skipIdx, out.String())
	}
}

func TestRenderDiffAndMultiTargetHTML(t *testing.T) {
	oldRep := core.NewAuditReport([]string{"https://example.com"})
	newRep := core.NewAuditReport([]string{"https://example.com", "vps1.example.com"})
	newRep.Results = []core.ModuleResult{{
		Module: "http_headers",
		Target: "vps1.example.com",
		Status: "ok",
		Findings: []core.Finding{{
			Module:   "http_headers",
			RuleID:   "HTTP-001",
			Title:    "Missing header: strict-transport-security",
			Severity: core.SeverityMedium,
			Target:   "vps1.example.com",
			Detail:   "Missing HSTS",
		}},
	}}

	diff := core.DiffReports(oldRep, newRep)
	diff.OldPath = "old.json"
	diff.NewPath = "new.json"

	var out bytes.Buffer
	RenderDiff(&out, diff, false)
	text := ansiEscapeRe.ReplaceAllString(out.String(), "")
	if !strings.Contains(text, "+ NEW") || !strings.Contains(text, "new: 1, fixed: 0, unchanged: 0") {
		t.Fatalf("unexpected diff output:\n%s", text)
	}

	htmlPath := filepath.Join(t.TempDir(), "consolidated.html")
	if err := WriteHTML(newRep, htmlPath); err != nil {
		t.Fatalf("WriteHTML failed: %v", err)
	}
	htmlRaw, _ := os.ReadFile(htmlPath)
	if !strings.Contains(string(htmlRaw), `id="targetFilter"`) {
		t.Fatalf("expected targetFilter dropdown in multi-target HTML report")
	}
}

func TestWritePDF(t *testing.T) {
	rep := core.NewAuditReport([]string{"https://example.com", "vps1.example.com"})
	rep.Results = []core.ModuleResult{
		{
			Module: "http_headers", Target: "https://example.com", Status: "ok", DurationMS: 42,
			Findings: []core.Finding{{
				Module:      "http_headers",
				RuleID:      "HTTP-001",
				Title:       "Missing header: strict-transport-security",
				Severity:    core.SeverityMedium,
				Target:      "https://example.com",
				Detail:      "Response did not include HSTS header.",
				Remediation: "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
				Evidence:    map[string]string{"url": "https://example.com"},
			}},
		},
		{
			Module: "port_scan", Target: "vps1.example.com", Status: "ok", DurationMS: 120,
			Findings: []core.Finding{{
				Module:   "port_scan",
				RuleID:   "PORT-INFO",
				Title:    "Open TCP ports detected (3)",
				Severity: core.SeverityInfo,
				Target:   "vps1.example.com",
				Detail:   "22/SSH, 80/HTTP, 443/HTTPS",
			}},
		},
	}

	pdfPath := filepath.Join(t.TempDir(), "report.pdf")
	if err := WritePDF(rep, pdfPath); err != nil {
		t.Fatalf("WritePDF failed: %v", err)
	}
	raw, err := os.ReadFile(pdfPath)
	if err != nil {
		t.Fatalf("read pdf failed: %v", err)
	}
	if len(raw) < 1000 || !strings.HasPrefix(string(raw[:5]), "%PDF-") {
		t.Fatalf("invalid pdf header/size: len=%d", len(raw))
	}
}
