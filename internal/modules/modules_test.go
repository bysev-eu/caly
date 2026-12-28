package modules

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"caly/internal/core"
)

func TestRepoSecretsScanner(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, ".env"), []byte("DEBUG=true\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "config.go"), []byte(`const key = "AKIA1234567890ABCDEF"`+"\n"), 0o644)

	target, err := core.ParseTarget(dir)
	if err != nil {
		t.Fatalf("parse target failed: %v", err)
	}

	mod := &RepoSecretsModule{}
	findings, err := mod.Run(context.Background(), target)
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}

	foundEnv, foundAWS := false, false
	for _, f := range findings {
		if f.RuleID == "SEC-ENV" {
			foundEnv = true
		}
		if f.RuleID == "SEC-001" {
			foundAWS = true
		}
		if strings.Contains(f.Detail, "AKIA1234567890ABCDEF") {
			t.Fatalf("secret was not redacted in detail: %s", f.Detail)
		}
	}
	if !foundEnv || !foundAWS {
		t.Fatalf("expected SEC-ENV and SEC-001, got %+v", findings)
	}
}

func TestAuditHTMLContent(t *testing.T) {
	sample := `<form action="http://example.com/login" method="post"><input type="password"></form>` +
		`<script src="https://cdn.other.org/app.js"></script>` +
		`<a href="https://other.org" target="_blank">ext</a>`

	summary, err := auditHTMLContent(sample)
	if err != nil {
		t.Fatalf("html parse failed: %v", err)
	}
	if len(summary.forms) != 1 || !summary.forms[0].hasPassword {
		t.Fatalf("expected 1 password form, got %+v", summary.forms)
	}
	if len(summary.externalNoSRI) != 1 || summary.unsafeBlankLinks != 1 {
		t.Fatalf("unexpected html audit summary: %+v", summary)
	}
}

func TestOpenApiAudit(t *testing.T) {
	specJSON := `{
		"openapi": "3.0.1",
		"info": {"title": "Demo API", "version": "1.0"},
		"servers": [{"url": "http://api.example.com"}],
		"paths": {
			"/users": {
				"post": {
					"parameters": [{"name": "api_key", "in": "query"}]
				}
			}
		}
	}`
	spec, ok := parseOpenAPISpec([]byte(specJSON))
	if !ok {
		t.Fatalf("failed to parse valid openapi spec")
	}
	findings := auditOpenAPISpec("openapi_audit", "https://api.example.com", "/openapi.json", spec)
	got := make(map[string]bool)
	for _, f := range findings {
		got[f.RuleID] = true
	}
	for _, expected := range []string{"API-001", "API-002", "API-003", "API-INFO"} {
		if !got[expected] {
			t.Fatalf("expected rule %s in findings: %+v", expected, findings)
		}
	}
}
