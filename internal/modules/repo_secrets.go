package modules

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"caly/internal/core"
)

var skipDirs = map[string]bool{
	".git":         true,
	".venv":        true,
	"venv":         true,
	"node_modules": true,
	"__pycache__":  true,
	"dist":         true,
	"build":        true,
	".next":        true,
	".nuxt":        true,
	"report":       true,
}

const maxScanFileBytes = 512 * 1024

type secretRule struct {
	ruleID   string
	title    string
	severity core.Severity
	regex    *regexp.Regexp
}

var secretRules = []secretRule{
	{"SEC-001", "AWS Access Key ID", core.SeverityHigh, regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"SEC-002", "GitHub Personal Access Token", core.SeverityHigh, regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b`)},
	{"SEC-003", "Stripe Live Secret Key", core.SeverityCritical, regexp.MustCompile(`\bsk_live_[0-9a-zA-Z]{24,}\b`)},
	{"SEC-004", "Google API Key", core.SeverityMedium, regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)},
	{"SEC-005", "Slack Token", core.SeverityHigh, regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z\-]{10,48}\b`)},
	{"SEC-006", "Private Key Material", core.SeverityCritical, regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)},
	{"SEC-007", "Database URL with embedded credentials", core.SeverityHigh, regexp.MustCompile(`\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^:\s/]+:[^@\s/]+@[^\s]+`)},
}

func redactSecret(val string) string {
	if len(val) <= 10 {
		return "***"
	}
	return val[:6] + "..." + val[len(val)-4:]
}

type RepoSecretsModule struct{}

func (m *RepoSecretsModule) Name() string        { return "repo_secrets" }
func (m *RepoSecretsModule) Description() string { return "Scan local repositories for hardcoded API keys, tokens, and private keys" }
func (m *RepoSecretsModule) SupportedTargets() []core.TargetKind {
	return []core.TargetKind{core.TargetRepo}
}
func (m *RepoSecretsModule) Profiles() []string       { return []string{"quick", "ci", "code", "full"} }
func (m *RepoSecretsModule) RequiresHostIP() bool     { return false }
func (m *RepoSecretsModule) DedupeByBaseDomain() bool { return false }

func (m *RepoSecretsModule) Run(ctx context.Context, target core.Target) ([]core.Finding, error) {
	if target.Path == "" {
		return nil, fmt.Errorf("repository path is empty")
	}
	if _, err := os.Stat(target.Path); err != nil {
		return nil, fmt.Errorf("repository path not found: %s", target.Raw)
	}

	findings := make([]core.Finding, 0)

	err := filepath.WalkDir(target.Path, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}

		rel, err := filepath.Rel(target.Path, p)
		if err != nil {
			rel = d.Name()
		}
		rel = filepath.ToSlash(rel)

		// flag .env files (ignoring example/sample/template files)
		name := d.Name()
		if name == ".env" || (strings.HasPrefix(name, ".env.") &&
			!strings.HasSuffix(name, ".example") &&
			!strings.HasSuffix(name, ".sample") &&
			!strings.HasSuffix(name, ".template")) {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "SEC-ENV",
				Title:       fmt.Sprintf("Environment file present in repo: %s", rel),
				Severity:    core.SeverityMedium,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("Found '%s'. Ensure it is listed in .gitignore and never committed.", rel),
				Remediation: "Add .env* to .gitignore and rotate any credentials if tracked by git.",
			})
		}

		info, err := d.Info()
		if err != nil || info.Size() > maxScanFileBytes {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		// skip binary files
		probeLen := len(raw)
		if probeLen > 1024 {
			probeLen = 1024
		}
		if bytes.IndexByte(raw[:probeLen], 0) >= 0 {
			return nil
		}

		lines := strings.Split(string(raw), "\n")
		for idx, line := range lines {
			for _, rule := range secretRules {
				if match := rule.regex.FindString(line); match != "" {
					redacted := redactSecret(match)
					lineNum := idx + 1
					findings = append(findings, core.Finding{
						Module:      m.Name(),
						RuleID:      rule.ruleID,
						Title:       rule.title,
						Severity:    rule.severity,
						Target:      target.Raw,
						Detail:      fmt.Sprintf("%s:%d matched %s", rel, lineNum, redacted),
						Remediation: "Move secrets to environment variables or a secret manager and rotate the credential.",
						Evidence:    map[string]string{"file": rel, "line": strconv.Itoa(lineNum), "match": redacted},
					})
				}
			}
		}

		return nil
	})

	return findings, err
}
