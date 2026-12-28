package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type DiffReport struct {
	OldPath      string         `json:"old_path"`
	NewPath      string         `json:"new_path"`
	OldStartedAt string         `json:"old_started_at,omitempty"`
	NewStartedAt string         `json:"new_started_at,omitempty"`
	Summary      map[string]int `json:"summary"`
	New          []Finding      `json:"new"`
	Fixed        []Finding      `json:"fixed"`
	Unchanged    []Finding      `json:"unchanged"`
}

// ResolveReportPath accepts either a report.json file or a run directory containing report.json.
func ResolveReportPath(input string) string {
	info, err := os.Stat(input)
	if err == nil && info.IsDir() {
		return filepath.Join(input, "report.json")
	}
	return input
}

func LoadReportFile(path string) (*AuditReport, error) {
	resolved := ResolveReportPath(path)
	data, err := os.ReadFile(resolved)
	if err != nil {
		return nil, err
	}
	var rep AuditReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, err
	}
	return &rep, nil
}

type runFolder struct {
	slug       string
	timestamp  string
	reportPath string
}

// FindLatestReports finds the two most recent report.json files for a given domain/slug inside outDir.
func FindLatestReports(outDir, domain string) (string, string, error) {
	dirEntries, err := os.ReadDir(outDir)
	if err != nil {
		return "", "", fmt.Errorf("cannot read report directory %q: %w", outDir, err)
	}

	wantSlug := ""
	if strings.TrimSpace(domain) != "" {
		if parsed, err := ParseTarget(domain); err == nil {
			wantSlug = strings.ToLower(parsed.Slug())
		} else {
			wantSlug = strings.ToLower(strings.TrimSpace(domain))
		}
	}

	bySlug := make(map[string][]runFolder)
	for _, entry := range dirEntries {
		if !entry.IsDir() {
			continue
		}
		slug, ts, ok := strings.Cut(entry.Name(), ",")
		if !ok || slug == "" || ts == "" {
			continue
		}
		repPath := filepath.Join(outDir, entry.Name(), "report.json")
		if _, err := os.Stat(repPath); err != nil {
			continue
		}
		lowerSlug := strings.ToLower(slug)
		bySlug[lowerSlug] = append(bySlug[lowerSlug], runFolder{
			slug:       lowerSlug,
			timestamp:  ts,
			reportPath: repPath,
		})
	}

	if wantSlug != "" {
		runs := bySlug[wantSlug]
		if len(runs) < 2 {
			return "", "", fmt.Errorf("need at least 2 saved reports for %q in %s (found %d)", wantSlug, outDir, len(runs))
		}
		sort.Slice(runs, func(i, j int) bool { return runs[i].timestamp < runs[j].timestamp })
		return runs[len(runs)-2].reportPath, runs[len(runs)-1].reportPath, nil
	}

	// if no domain specified, pick the slug with the most recent run that has >= 2 reports
	bestSlug := ""
	bestTS := ""
	for slug, runs := range bySlug {
		if len(runs) < 2 {
			continue
		}
		sort.Slice(runs, func(i, j int) bool { return runs[i].timestamp < runs[j].timestamp })
		latestTS := runs[len(runs)-1].timestamp
		if latestTS > bestTS {
			bestTS = latestTS
			bestSlug = slug
		}
	}
	if bestSlug == "" {
		return "", "", fmt.Errorf("no domain in %s has at least 2 saved reports to diff", outDir)
	}
	runs := bySlug[bestSlug]
	return runs[len(runs)-2].reportPath, runs[len(runs)-1].reportPath, nil
}

// FindingFingerprint builds a stable identity key for comparing findings across runs.
func FindingFingerprint(f Finding) string {
	parts := []string{
		strings.ToLower(strings.TrimSpace(f.Target)),
		f.Module,
		f.RuleID,
		f.Title,
	}
	for _, key := range []string{"file", "line", "path", "cookie", "port", "subdomain"} {
		if val := f.Evidence[key]; val != "" {
			parts = append(parts, key+"="+val)
		}
	}
	return strings.Join(parts, "|")
}

func sortFindings(items []Finding) {
	sort.SliceStable(items, func(i, j int) bool {
		ri := SeverityRank(items[i].Severity)
		rj := SeverityRank(items[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if items[i].Target != items[j].Target {
			return items[i].Target < items[j].Target
		}
		return items[i].RuleID < items[j].RuleID
	})
}

func DiffReports(oldRep, newRep *AuditReport) *DiffReport {
	oldMap := make(map[string]Finding)
	for _, f := range oldRep.AllFindings() {
		oldMap[FindingFingerprint(f)] = f
	}

	newMap := make(map[string]Finding)
	for _, f := range newRep.AllFindings() {
		newMap[FindingFingerprint(f)] = f
	}

	diff := &DiffReport{
		OldStartedAt: oldRep.StartedAt,
		NewStartedAt: newRep.StartedAt,
		New:          make([]Finding, 0),
		Fixed:        make([]Finding, 0),
		Unchanged:    make([]Finding, 0),
	}

	for key, f := range newMap {
		if _, existed := oldMap[key]; existed {
			diff.Unchanged = append(diff.Unchanged, f)
		} else {
			diff.New = append(diff.New, f)
		}
	}

	for key, f := range oldMap {
		if _, stillPresent := newMap[key]; !stillPresent {
			diff.Fixed = append(diff.Fixed, f)
		}
	}

	sortFindings(diff.New)
	sortFindings(diff.Fixed)
	sortFindings(diff.Unchanged)

	diff.Summary = map[string]int{
		"new":       len(diff.New),
		"fixed":     len(diff.Fixed),
		"unchanged": len(diff.Unchanged),
	}
	return diff
}

func (d *DiffReport) HasNewSeverityAtLeast(threshold Severity) bool {
	minLevel := SeverityRank(threshold)
	for _, f := range d.New {
		if SeverityRank(f.Severity) >= minLevel {
			return true
		}
	}
	return false
}
