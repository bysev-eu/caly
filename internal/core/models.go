package core

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const Version = "0.6.0"

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

var severityOrder = map[Severity]int{
	SeverityCritical: 4,
	SeverityHigh:     3,
	SeverityMedium:   2,
	SeverityLow:      1,
	SeverityInfo:     0,
}

func ParseSeverity(s string) (Severity, error) {
	sev := Severity(strings.ToLower(strings.TrimSpace(s)))
	if _, ok := severityOrder[sev]; !ok {
		return "", fmt.Errorf("invalid severity %q (expected info, low, medium, high, critical)", s)
	}
	return sev, nil
}

func SeverityRank(s Severity) int {
	return severityOrder[s]
}

type TargetKind string

const (
	TargetDomain TargetKind = "domain"
	TargetURL    TargetKind = "url"
	TargetRepo   TargetKind = "repo"
)

type Target struct {
	Raw  string     `json:"raw"`
	Kind TargetKind `json:"kind"`
	Host string     `json:"host,omitempty"`
	Port int        `json:"port,omitempty"`
	URL  string     `json:"url,omitempty"`
	Path string     `json:"path,omitempty"`
}

var slugSanitizer = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// BaseDomain extracts the apex domain (handles common 2-part public suffixes).
func BaseDomain(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	parts := strings.Split(h, ".")
	if len(parts) <= 2 {
		return h
	}
	lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
	switch lastTwo {
	case "co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "com.br":
		if len(parts) >= 3 {
			return strings.Join(parts[len(parts)-3:], ".")
		}
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

func (t Target) BaseDomain() string {
	if t.Host == "" {
		return ""
	}
	return BaseDomain(t.Host)
}

func (t Target) IsSubdomain() bool {
	if t.Host == "" {
		return false
	}
	return strings.ToLower(t.Host) != t.BaseDomain()
}

func (t Target) Slug() string {
	base := t.Host
	if base == "" && t.Path != "" {
		base = filepath.Base(t.Path)
	}
	if base == "" {
		base = t.Raw
	}
	cleaned := strings.Trim(slugSanitizer.ReplaceAllString(base, "_"), "._-")
	if cleaned == "" {
		return "target"
	}
	return cleaned
}

func ParseTarget(raw string) (Target, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return Target{}, fmt.Errorf("empty target")
	}

	// detect explicit http/https urls
	if strings.HasPrefix(cleaned, "http://") || strings.HasPrefix(cleaned, "https://") {
		u, err := url.Parse(cleaned)
		if err != nil || u.Hostname() == "" {
			return Target{}, fmt.Errorf("invalid url target: %s", raw)
		}
		port, _ := strconv.Atoi(u.Port())
		return Target{
			Raw:  cleaned,
			Kind: TargetURL,
			Host: strings.ToLower(u.Hostname()),
			Port: port,
			URL:  cleaned,
		}, nil
	}

	// detect local filesystem paths
	if _, err := os.Stat(cleaned); err == nil ||
		strings.HasPrefix(cleaned, "./") ||
		strings.HasPrefix(cleaned, "../") ||
		strings.HasPrefix(cleaned, ".\\") ||
		strings.HasPrefix(cleaned, "..\\") ||
		strings.HasPrefix(cleaned, "/") ||
		strings.HasPrefix(cleaned, "~") ||
		filepath.IsAbs(cleaned) {
		pathVal := cleaned
		if strings.HasPrefix(pathVal, "~") {
			if home, err := os.UserHomeDir(); err == nil {
				pathVal = filepath.Join(home, strings.TrimPrefix(pathVal, "~"))
			}
		}
		abs, err := filepath.Abs(pathVal)
		if err != nil {
			return Target{}, err
		}
		return Target{
			Raw:  cleaned,
			Kind: TargetRepo,
			Path: abs,
		}, nil
	}

	// fallback to bare domain (optionally with port)
	u, err := url.Parse("https://" + cleaned)
	if err != nil || u.Hostname() == "" || !strings.Contains(u.Hostname(), ".") {
		return Target{}, fmt.Errorf("unrecognized target (expected url, domain, or local path): %s", raw)
	}
	port, _ := strconv.Atoi(u.Port())
	return Target{
		Raw:  cleaned,
		Kind: TargetDomain,
		Host: strings.ToLower(u.Hostname()),
		Port: port,
		URL:  "https://" + cleaned,
	}, nil
}

type Finding struct {
	Module      string            `json:"module"`
	RuleID      string            `json:"rule_id"`
	Title       string            `json:"title"`
	Severity    Severity          `json:"severity"`
	Target      string            `json:"target"`
	Detail      string            `json:"detail"`
	Remediation string            `json:"remediation,omitempty"`
	Evidence    map[string]string `json:"evidence,omitempty"`
}

type ModuleResult struct {
	Module     string    `json:"module"`
	Target     string    `json:"target"`
	Status     string    `json:"status"`
	DurationMS int64     `json:"duration_ms"`
	Error      string    `json:"error,omitempty"`
	SkipReason string    `json:"skip_reason,omitempty"`
	Findings   []Finding `json:"findings"`
}

type AuditReport struct {
	StartedAt string         `json:"started_at"`
	Targets   []string       `json:"targets"`
	Summary   map[string]int `json:"summary"`
	Results   []ModuleResult `json:"results"`
}

func NewAuditReport(targets []string) *AuditReport {
	return &AuditReport{
		StartedAt: time.Now().UTC().Format(time.RFC3339),
		Targets:   targets,
		Results:   make([]ModuleResult, 0),
	}
}

func (r *AuditReport) AllFindings() []Finding {
	items := make([]Finding, 0)
	for _, res := range r.Results {
		items = append(items, res.Findings...)
	}
	// sort highest severity first, then by target and rule id
	sort.SliceStable(items, func(i, j int) bool {
		ri := severityOrder[items[i].Severity]
		rj := severityOrder[items[j].Severity]
		if ri != rj {
			return ri > rj
		}
		if items[i].Target != items[j].Target {
			return items[i].Target < items[j].Target
		}
		return items[i].RuleID < items[j].RuleID
	})
	return items
}

func (r *AuditReport) ComputeSummary() map[string]int {
	counts := map[string]int{
		string(SeverityInfo):     0,
		string(SeverityLow):      0,
		string(SeverityMedium):   0,
		string(SeverityHigh):     0,
		string(SeverityCritical): 0,
	}
	for _, f := range r.AllFindings() {
		counts[string(f.Severity)]++
	}
	r.Summary = counts
	return counts
}

func (r *AuditReport) ForTarget(rawTarget string) *AuditReport {
	sliced := &AuditReport{
		StartedAt: r.StartedAt,
		Targets:   []string{rawTarget},
		Results:   make([]ModuleResult, 0),
	}
	for _, res := range r.Results {
		if res.Target == rawTarget {
			sliced.Results = append(sliced.Results, res)
		}
	}
	sliced.ComputeSummary()
	return sliced
}

func (r *AuditReport) ForTargets(rawTargets []string) *AuditReport {
	targetSet := make(map[string]bool, len(rawTargets))
	for _, t := range rawTargets {
		targetSet[t] = true
	}
	sliced := &AuditReport{
		StartedAt: r.StartedAt,
		Targets:   append([]string(nil), rawTargets...),
		Results:   make([]ModuleResult, 0),
	}
	for _, res := range r.Results {
		if targetSet[res.Target] {
			sliced.Results = append(sliced.Results, res)
		}
	}
	sliced.ComputeSummary()
	return sliced
}

func (r *AuditReport) HasSeverityAtLeast(threshold Severity) bool {
	minLevel := severityOrder[threshold]
	for _, f := range r.AllFindings() {
		if severityOrder[f.Severity] >= minLevel {
			return true
		}
	}
	return false
}

// Score computes a 0-100 posture score and letter grade from findings severity.
func (r *AuditReport) Score() (int, string) {
	summary := r.ComputeSummary()
	score := 100
	score -= summary[string(SeverityCritical)] * 25
	score -= summary[string(SeverityHigh)] * 12
	score -= summary[string(SeverityMedium)] * 5
	score -= summary[string(SeverityLow)] * 2
	if score < 0 {
		score = 0
	}
	switch {
	case score >= 95:
		return score, "A+"
	case score >= 85:
		return score, "A"
	case score >= 75:
		return score, "B"
	case score >= 60:
		return score, "C"
	case score >= 40:
		return score, "D"
	default:
		return score, "F"
	}
}
