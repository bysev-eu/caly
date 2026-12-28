package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type dummyModule struct {
	name     string
	needsIP  bool
	dedupe   bool
	findings []Finding
}

func (d *dummyModule) Name() string        { return d.name }
func (d *dummyModule) Description() string { return "test module" }
func (d *dummyModule) SupportedTargets() []TargetKind {
	return []TargetKind{TargetDomain, TargetURL}
}
func (d *dummyModule) Profiles() []string       { return []string{"quick", "full"} }
func (d *dummyModule) RequiresHostIP() bool     { return d.needsIP }
func (d *dummyModule) DedupeByBaseDomain() bool { return d.dedupe }
func (d *dummyModule) Run(ctx context.Context, target Target) ([]Finding, error) {
	return d.findings, nil
}

type fakeDiscoverer struct {
	subs []string
}

func (f fakeDiscoverer) DiscoverSubdomains(ctx context.Context, base string) ([]string, error) {
	return f.subs, nil
}

func TestParseTargetAndBaseDomain(t *testing.T) {
	u, err := ParseTarget("https://vps1.example.com:8443/path")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if u.Kind != TargetURL || u.Host != "vps1.example.com" || u.Port != 8443 {
		t.Fatalf("unexpected url target: %+v", u)
	}
	if u.BaseDomain() != "example.com" || !u.IsSubdomain() {
		t.Fatalf("expected subdomain of example.com, got %s", u.BaseDomain())
	}

	d, err := ParseTarget("example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.Kind != TargetDomain || d.IsSubdomain() {
		t.Fatalf("expected apex domain, got %+v", d)
	}

	repo, err := ParseTarget(t.TempDir())
	if err != nil || repo.Kind != TargetRepo {
		t.Fatalf("expected repo target, got %+v (%v)", repo, err)
	}
}

func TestScopeAndBaseline(t *testing.T) {
	policy := ScopePolicy{AllowedDomains: []string{"example.com", "*.example.com"}}
	t1, _ := ParseTarget("https://vps1.example.com")
	t2, _ := ParseTarget("other.org")
	if !policy.IsAllowed(t1) || policy.IsAllowed(t2) {
		t.Fatalf("scope allowlist check failed")
	}

	bf := &BaselineFilter{
		Rules: []IgnoreRule{{RuleID: "TEST-001", Expires: "2099-01-01"}},
	}
	kept := bf.Apply([]Finding{{RuleID: "TEST-001", Severity: SeverityHigh}})
	if len(kept) != 0 {
		t.Fatalf("expected finding to be suppressed")
	}
}

func TestRunnerDedupeAndExpand(t *testing.T) {
	reg := NewRegistry()
	_ = reg.Register(&dummyModule{
		name:   "subdomains",
		dedupe: true,
		findings: []Finding{{
			Module:   "subdomains",
			RuleID:   "SUB-INFO",
			Severity: SeverityInfo,
		}},
	})

	runner := NewRunner(reg)
	runner.CheckDNSPrework = false
	runner.Timeout = 2 * time.Second

	t1, _ := ParseTarget("vps1.example.com")
	t2, _ := ParseTarget("www.example.com")
	rep, err := runner.Run(context.Background(), []Target{t1, t2}, nil, "quick")
	if err != nil {
		t.Fatalf("unexpected run error: %v", err)
	}

	okCount, skipCount := 0, 0
	for _, r := range rep.Results {
		if r.Status == "ok" {
			okCount++
		} else if r.Status == "skipped" {
			skipCount++
		}
	}
	if okCount != 1 || skipCount != 1 {
		t.Fatalf("expected 1 ok and 1 skipped (dedupe), got ok=%d skipped=%d", okCount, skipCount)
	}

	// test subdomain expansion
	baseTarget, _ := ParseTarget("example.com")
	expanded := runner.ExpandTargets(context.Background(), []Target{baseTarget}, fakeDiscoverer{
		subs: []string{"vps1.example.com", "evil.other.com"},
	})
	if len(expanded) != 2 || expanded[1].Host != "vps1.example.com" {
		t.Fatalf("unexpected expanded targets: %+v", expanded)
	}
}

func TestRunnerProgressEvents(t *testing.T) {
	reg := NewRegistry()
	_ = reg.Register(&dummyModule{
		name: "dummy_a",
	})
	_ = reg.Register(&dummyModule{
		name: "dummy_b",
	})

	runner := NewRunner(reg)
	runner.CheckDNSPrework = false
	runner.Concurrency = 1

	events := make([]ProgressEvent, 0)
	runner.OnProgress = func(ev ProgressEvent) {
		events = append(events, ev)
	}

	target, _ := ParseTarget("example.com")
	if _, err := runner.Run(context.Background(), []Target{target}, nil, "quick"); err != nil {
		t.Fatalf("unexpected run error: %v", err)
	}
	if len(events) != 4 {
		t.Fatalf("expected 4 progress events (2 start + 2 done), got %d: %+v", len(events), events)
	}
	last := events[len(events)-1]
	if !last.Done || last.Completed != 2 || last.Total != 2 {
		t.Fatalf("unexpected final progress event: %+v", last)
	}
}

func TestZoneFindingDeduplication(t *testing.T) {
	apex, _ := ParseTarget("https://example.com")
	sub1, _ := ParseTarget("vps1.example.com")
	sub2, _ := ParseTarget("www.example.com")

	// when apex is present in targets, subdomains skip apex-inherited zone findings
	ctxWithApex := newRunContext(context.Background(), []Target{apex, sub1, sub2}, false)
	if !ShouldReportZoneFinding(ctxWithApex, apex, "DNS-006") {
		t.Fatalf("apex should report zone finding")
	}
	if ShouldReportZoneFinding(ctxWithApex, sub1, "DNS-006") || ShouldReportZoneFinding(ctxWithApex, sub2, "DNS-006") {
		t.Fatalf("subdomains should skip zone finding when apex is in run")
	}

	// when apex is NOT present, only the first subdomain claims and reports the zone finding
	ctxSubsOnly := newRunContext(context.Background(), []Target{sub1, sub2}, false)
	if !ShouldReportZoneFinding(ctxSubsOnly, sub1, "DNS-006") {
		t.Fatalf("first subdomain should claim zone finding")
	}
	if ShouldReportZoneFinding(ctxSubsOnly, sub2, "DNS-006") {
		t.Fatalf("second subdomain should not duplicate zone finding")
	}
}

func TestDiffReports(t *testing.T) {
	oldRep := NewAuditReport([]string{"https://example.com"})
	oldRep.Results = []ModuleResult{{
		Module: "http_headers",
		Target: "https://example.com",
		Status: "ok",
		Findings: []Finding{
			{Module: "http_headers", RuleID: "HTTP-001", Title: "Missing HSTS", Severity: SeverityMedium, Target: "https://example.com"},
			{Module: "port_scan", RuleID: "PORT-8080", Title: "Exposed 8080", Severity: SeverityLow, Target: "https://example.com", Evidence: map[string]string{"port": "8080"}},
		},
	}}

	newRep := NewAuditReport([]string{"https://example.com"})
	newRep.Results = []ModuleResult{{
		Module: "http_headers",
		Target: "https://example.com",
		Status: "ok",
		Findings: []Finding{
			{Module: "http_headers", RuleID: "HTTP-001", Title: "Missing HSTS", Severity: SeverityMedium, Target: "https://example.com"},
			{Module: "tls_check", RuleID: "TLS-004", Title: "Cert expires soon", Severity: SeverityHigh, Target: "https://example.com"},
		},
	}}

	diff := DiffReports(oldRep, newRep)
	if diff.Summary["new"] != 1 || diff.Summary["fixed"] != 1 || diff.Summary["unchanged"] != 1 {
		t.Fatalf("unexpected diff summary: %+v", diff.Summary)
	}
	if diff.New[0].RuleID != "TLS-004" || diff.Fixed[0].RuleID != "PORT-8080" {
		t.Fatalf("unexpected diff items: new=%+v fixed=%+v", diff.New, diff.Fixed)
	}
	if !diff.HasNewSeverityAtLeast(SeverityHigh) || diff.HasNewSeverityAtLeast(SeverityCritical) {
		t.Fatalf("unexpected HasNewSeverityAtLeast result")
	}
}

func TestScoreAndFindLatestReports(t *testing.T) {
	rep := NewAuditReport([]string{"https://example.com"})
	rep.Results = []ModuleResult{{
		Module: "http_headers",
		Target: "https://example.com",
		Status: "ok",
		Findings: []Finding{
			{RuleID: "HTTP-001", Severity: SeverityMedium, Target: "https://example.com"},
			{RuleID: "HTTP-003", Severity: SeverityLow, Target: "https://example.com"},
		},
	}}
	score, grade := rep.Score()
	if score != 93 || grade != "A" {
		t.Fatalf("expected 93/A, got %d/%s", score, grade)
	}

	dir := t.TempDir()
	d1 := filepath.Join(dir, "example.com,2026-12-27_14-00-00")
	d2 := filepath.Join(dir, "example.com,2026-12-27_15-00-00")
	d3 := filepath.Join(dir, "example.com,2026-12-27_16-00-00")
	for _, d := range []string{d1, d2, d3} {
		_ = os.MkdirAll(d, 0o755)
		_ = os.WriteFile(filepath.Join(d, "report.json"), []byte(`{"targets":["example.com"],"results":[]}`), 0o644)
	}

	oldP, newP, err := FindLatestReports(dir, "https://example.com")
	if err != nil {
		t.Fatalf("FindLatestReports failed: %v", err)
	}
	if oldP != filepath.Join(d2, "report.json") || newP != filepath.Join(d3, "report.json") {
		t.Fatalf("unexpected latest pair: old=%s new=%s", oldP, newP)
	}
}
