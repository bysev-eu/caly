package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"

	"caly/internal/core"
)

type LocalSastModule struct{}

func (m *LocalSastModule) Name() string        { return "local_sast" }
func (m *LocalSastModule) Description() string { return "Wrap local Semgrep, Trivy, and Gitleaks CLI tools for repository checks" }
func (m *LocalSastModule) SupportedTargets() []core.TargetKind {
	return []core.TargetKind{core.TargetRepo}
}
func (m *LocalSastModule) Profiles() []string       { return []string{"ci", "code", "full"} }
func (m *LocalSastModule) RequiresHostIP() bool     { return false }
func (m *LocalSastModule) DedupeByBaseDomain() bool { return false }

func (m *LocalSastModule) Run(ctx context.Context, target core.Target) ([]core.Finding, error) {
	if _, err := os.Stat(target.Path); err != nil {
		return nil, fmt.Errorf("repository path not found: %s", target.Raw)
	}

	findings := make([]core.Finding, 0)
	ranAny := false

	if _, err := exec.LookPath("semgrep"); err == nil {
		ranAny = true
		if out, err := m.runSemgrep(ctx, target); err == nil {
			findings = append(findings, out...)
		}
	}

	if _, err := exec.LookPath("trivy"); err == nil {
		ranAny = true
		if out, err := m.runTrivy(ctx, target); err == nil {
			findings = append(findings, out...)
		}
	}

	if _, err := exec.LookPath("gitleaks"); err == nil {
		ranAny = true
		if out, err := m.runGitleaks(ctx, target); err == nil {
			findings = append(findings, out...)
		}
	}

	if !ranAny {
		findings = append(findings, core.Finding{
			Module:      m.Name(),
			RuleID:      "SAST-INFO",
			Title:       "No external SAST CLI installed",
			Severity:    core.SeverityInfo,
			Target:      target.Raw,
			Detail:      "None of 'semgrep', 'trivy', or 'gitleaks' were found in PATH.",
			Remediation: "Install semgrep, trivy, or gitleaks locally to extend static code and CVE coverage.",
		})
	}

	return findings, nil
}

func (m *LocalSastModule) runSemgrep(ctx context.Context, target core.Target) ([]core.Finding, error) {
	cmd := exec.CommandContext(ctx, "semgrep", "scan", "--config", "auto", "--json", "--quiet", target.Path)
	stdout, _ := cmd.Output()
	if len(stdout) == 0 {
		return nil, nil
	}

	var payload struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
			Extra struct {
				Severity string `json:"severity"`
				Message  string `json:"message"`
			} `json:"extra"`
		} `json:"results"`
	}
	if err := json.Unmarshal(stdout, &payload); err != nil {
		return nil, err
	}

	out := make([]core.Finding, 0, len(payload.Results))
	for _, item := range payload.Results {
		sev := core.SeverityInfo
		switch item.Extra.Severity {
		case "ERROR":
			sev = core.SeverityHigh
		case "WARNING":
			sev = core.SeverityMedium
		case "INFO":
			sev = core.SeverityLow
		}
		out = append(out, core.Finding{
			Module:      m.Name(),
			RuleID:      "SEMGREP:" + item.CheckID,
			Title:       item.Extra.Message,
			Severity:    sev,
			Target:      target.Raw,
			Detail:      fmt.Sprintf("%s:%d", item.Path, item.Start.Line),
			Remediation: "Review the flagged code location and apply the suggested fix.",
		})
	}
	return out, nil
}

func (m *LocalSastModule) runTrivy(ctx context.Context, target core.Target) ([]core.Finding, error) {
	cmd := exec.CommandContext(ctx, "trivy", "fs", "--format", "json", "--quiet", target.Path)
	stdout, _ := cmd.Output()
	if len(stdout) == 0 {
		return nil, nil
	}

	var payload struct {
		Results []struct {
			Target          string `json:"Target"`
			Vulnerabilities []struct {
				VulnerabilityID  string `json:"VulnerabilityID"`
				PkgName          string `json:"PkgName"`
				InstalledVersion string `json:"InstalledVersion"`
				FixedVersion     string `json:"FixedVersion"`
				Severity         string `json:"Severity"`
				Title            string `json:"Title"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(stdout, &payload); err != nil {
		return nil, err
	}

	out := make([]core.Finding, 0)
	for _, res := range payload.Results {
		for _, v := range res.Vulnerabilities {
			sev := core.SeverityInfo
			switch v.Severity {
			case "CRITICAL":
				sev = core.SeverityCritical
			case "HIGH":
				sev = core.SeverityHigh
			case "MEDIUM":
				sev = core.SeverityMedium
			case "LOW":
				sev = core.SeverityLow
			}
			title := v.Title
			if title == "" {
				title = "Vulnerable dependency: " + v.PkgName
			}
			rem := "Check upstream for a patched release."
			if v.FixedVersion != "" {
				rem = fmt.Sprintf("Upgrade %s to %s.", v.PkgName, v.FixedVersion)
			}
			out = append(out, core.Finding{
				Module:      m.Name(),
				RuleID:      v.VulnerabilityID,
				Title:       title,
				Severity:    sev,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("Package %s (%s) in %s", v.PkgName, v.InstalledVersion, res.Target),
				Remediation: rem,
			})
		}
	}
	return out, nil
}

func (m *LocalSastModule) runGitleaks(ctx context.Context, target core.Target) ([]core.Finding, error) {
	cmd := exec.CommandContext(ctx, "gitleaks", "detect", "--source", target.Path, "--report-format", "json", "--report-path", "-", "--no-banner")
	stdout, _ := cmd.Output()
	if len(stdout) == 0 {
		return nil, nil
	}

	var leaks []struct {
		RuleID      string `json:"RuleID"`
		Description string `json:"Description"`
		File        string `json:"File"`
		StartLine   int    `json:"StartLine"`
	}
	if err := json.Unmarshal(stdout, &leaks); err != nil {
		return nil, err
	}

	out := make([]core.Finding, 0, len(leaks))
	for _, l := range leaks {
		out = append(out, core.Finding{
			Module:      m.Name(),
			RuleID:      "GITLEAKS:" + l.RuleID,
			Title:       l.Description,
			Severity:    core.SeverityHigh,
			Target:      target.Raw,
			Detail:      fmt.Sprintf("%s:%d", l.File, l.StartLine),
			Remediation: "Revoke the exposed secret and scrub it from git history.",
		})
	}
	return out, nil
}
