package core

import (
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type ScopePolicy struct {
	AllowedDomains []string `yaml:"allowed_domains"`
	AllowedPaths   []string `yaml:"allowed_paths"`
}

func (s ScopePolicy) IsEnforced() bool {
	return len(s.AllowedDomains) > 0 || len(s.AllowedPaths) > 0
}

func (s ScopePolicy) IsAllowed(target Target) bool {
	if !s.IsEnforced() {
		return true
	}

	if (target.Kind == TargetDomain || target.Kind == TargetURL) && target.Host != "" {
		host := strings.ToLower(target.Host)
		for _, pattern := range s.AllowedDomains {
			p := strings.ToLower(strings.TrimSpace(pattern))
			if matched, err := path.Match(p, host); err == nil && matched {
				return true
			}
		}
		return false
	}

	if target.Kind == TargetRepo && target.Path != "" {
		resolved, err := filepath.Abs(target.Path)
		if err != nil {
			return false
		}
		for _, allowed := range s.AllowedPaths {
			allowedAbs, err := filepath.Abs(allowed)
			if err != nil {
				continue
			}
			if resolved == allowedAbs || strings.HasPrefix(resolved, allowedAbs+string(filepath.Separator)) {
				return true
			}
		}
		return false
	}

	return false
}

func LoadScopeFile(filePath string) (ScopePolicy, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return ScopePolicy{}, err
	}
	var wrapper struct {
		Scope *ScopePolicy `yaml:"scope"`
	}
	if err := yaml.Unmarshal(data, &wrapper); err == nil && wrapper.Scope != nil {
		return *wrapper.Scope, nil
	}
	var direct ScopePolicy
	if err := yaml.Unmarshal(data, &direct); err != nil {
		return ScopePolicy{}, err
	}
	return direct, nil
}

type IgnoreRule struct {
	RuleID  string `yaml:"rule_id"`
	Target  string `yaml:"target"`
	Reason  string `yaml:"reason"`
	Expires string `yaml:"expires"`
}

func (r IgnoreRule) Matches(f Finding, now time.Time) bool {
	if r.Expires != "" {
		exp, err := time.Parse("2006-01-02", r.Expires)
		if err == nil {
			today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
			if today.After(exp) {
				return false
			}
		}
	}
	if r.RuleID != f.RuleID {
		return false
	}
	if r.Target != "" && r.Target != f.Target {
		return false
	}
	return true
}

type BaselineFilter struct {
	Rules []IgnoreRule `yaml:"ignore"`
}

func LoadBaselineFile(filePath string) (*BaselineFilter, error) {
	if filePath == "" {
		return &BaselineFilter{}, nil
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return &BaselineFilter{}, nil
		}
		return nil, err
	}
	var bf BaselineFilter
	if err := yaml.Unmarshal(data, &bf); err != nil {
		return nil, err
	}
	return &bf, nil
}

func (b *BaselineFilter) Apply(findings []Finding) []Finding {
	if b == nil || len(b.Rules) == 0 {
		return findings
	}
	now := time.Now().UTC()
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		suppressed := false
		for _, rule := range b.Rules {
			if rule.Matches(f, now) {
				suppressed = true
				break
			}
		}
		if !suppressed {
			out = append(out, f)
		}
	}
	return out
}
