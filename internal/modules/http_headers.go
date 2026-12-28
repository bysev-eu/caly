package modules

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"caly/internal/core"
)

type headerCheck struct {
	name        string
	ruleID      string
	severity    core.Severity
	remediation string
}

var expectedHeaders = []headerCheck{
	{"strict-transport-security", "HTTP-001", core.SeverityMedium, "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."},
	{"content-security-policy", "HTTP-002", core.SeverityMedium, "Define a Content-Security-Policy header restricting script and resource origins."},
	{"x-content-type-options", "HTTP-003", core.SeverityLow, "Add 'X-Content-Type-Options: nosniff'."},
	{"x-frame-options", "HTTP-004", core.SeverityLow, "Add 'X-Frame-Options: DENY' (or CSP frame-ancestors)."},
	{"referrer-policy", "HTTP-005", core.SeverityLow, "Add 'Referrer-Policy: strict-origin-when-cross-origin' or stricter."},
	{"permissions-policy", "HTTP-006", core.SeverityInfo, "Add a Permissions-Policy header disabling unused browser features."},
}

var (
	hstsMaxAgeRe   = regexp.MustCompile(`(?i)max-age=(\d+)`)
	versionNumRe   = regexp.MustCompile(`\d+\.\d+`)
	versionHeaders = []string{"server", "x-powered-by", "x-aspnet-version", "x-runtime"}
)

type HttpHeadersModule struct{}

func (m *HttpHeadersModule) Name() string        { return "http_headers" }
func (m *HttpHeadersModule) Description() string { return "Audit HTTP security headers, CSP hygiene, CORS reflection, and cookies" }
func (m *HttpHeadersModule) SupportedTargets() []core.TargetKind {
	return []core.TargetKind{core.TargetDomain, core.TargetURL}
}
func (m *HttpHeadersModule) Profiles() []string       { return []string{"quick", "passive", "web", "full"} }
func (m *HttpHeadersModule) RequiresHostIP() bool     { return true }
func (m *HttpHeadersModule) DedupeByBaseDomain() bool { return false }

func (m *HttpHeadersModule) Run(ctx context.Context, target core.Target) ([]core.Finding, error) {
	if target.URL == "" {
		return nil, nil
	}

	client := newAuditHTTPClient(ctx, 10*time.Second, true)
	probeOrigin := "https://untrusted.example"

	// send untrusted origin to check cors reflection in one request
	resp, err := doAuditRequest(ctx, client, http.MethodGet, target, target.URL, map[string]string{
		"Origin": probeOrigin,
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	finalURL := resp.Request.URL.String()
	isHTTPS := strings.HasPrefix(finalURL, "https://")
	cspVal := resp.Header.Get("Content-Security-Policy")
	findings := make([]core.Finding, 0)

	// check missing defensive headers
	for _, hc := range expectedHeaders {
		if hc.name == "strict-transport-security" && !isHTTPS {
			continue
		}
		if hc.name == "x-frame-options" && strings.Contains(strings.ToLower(cspVal), "frame-ancestors") {
			continue
		}
		if resp.Header.Get(hc.name) == "" {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      hc.ruleID,
				Title:       fmt.Sprintf("Missing header: %s", hc.name),
				Severity:    hc.severity,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("Response from %s did not include '%s'.", finalURL, hc.name),
				Remediation: hc.remediation,
			})
		}
	}

	// check hsts max-age strength
	if hsts := resp.Header.Get("Strict-Transport-Security"); hsts != "" {
		if match := hstsMaxAgeRe.FindStringSubmatch(hsts); len(match) == 2 {
			if age, err := strconv.Atoi(match[1]); err == nil && age < 15768000 {
				findings = append(findings, core.Finding{
					Module:      m.Name(),
					RuleID:      "HTTP-001B",
					Title:       "Weak HSTS max-age (< 6 months)",
					Severity:    core.SeverityLow,
					Target:      target.Raw,
					Detail:      fmt.Sprintf("HSTS max-age is %ds; recommended minimum is 15768000s (6 months).", age),
					Remediation: "Increase max-age to at least 31536000 (1 year).",
					Evidence:    map[string]string{"strict-transport-security": hsts},
				})
			}
		}
	}

	// check weak csp directives
	if cspVal != "" {
		lowered := strings.ToLower(cspVal)
		weak := make([]string, 0)
		for _, tok := range []string{"'unsafe-inline'", "'unsafe-eval'"} {
			if strings.Contains(lowered, tok) {
				weak = append(weak, tok)
			}
		}
		if len(weak) > 0 {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "HTTP-002B",
				Title:       "Weak CSP directives detected",
				Severity:    core.SeverityLow,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("CSP allows %s, weakening XSS protection.", strings.Join(weak, ", ")),
				Remediation: "Migrate inline scripts to nonces or hashes and avoid unsafe-eval.",
				Evidence:    map[string]string{"csp_weak": strings.Join(weak, ", ")},
			})
		}
	}

	// check wildcard or reflected cors
	acao := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Origin"))
	acac := strings.ToLower(strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials")))
	if acao == probeOrigin {
		sev := core.SeverityMedium
		if acac == "true" {
			sev = core.SeverityHigh
		}
		findings = append(findings, core.Finding{
			Module:      m.Name(),
			RuleID:      "HTTP-007B",
			Title:       "Arbitrary CORS origin reflected",
			Severity:    sev,
			Target:      target.Raw,
			Detail:      fmt.Sprintf("Server reflected untrusted Origin '%s' (credentials=%s).", probeOrigin, acac),
			Remediation: "Validate Origin against a strict allowlist instead of echoing request Origin.",
			Evidence:    map[string]string{"acao": acao, "acac": acac},
		})
	} else if acao == "*" {
		sev := core.SeverityLow
		if acac == "true" {
			sev = core.SeverityHigh
		}
		findings = append(findings, core.Finding{
			Module:      m.Name(),
			RuleID:      "HTTP-007",
			Title:       "Wildcard CORS origin (*)",
			Severity:    sev,
			Target:      target.Raw,
			Detail:      "Access-Control-Allow-Origin is set to '*'.",
			Remediation: "Restrict CORS origins to trusted domains if serving non-public data.",
			Evidence:    map[string]string{"access-control-allow-origin": acao},
		})
	}

	// inspect set-cookie attributes
	for _, rawCookie := range resp.Header.Values("Set-Cookie") {
		parts := strings.SplitN(rawCookie, "=", 2)
		cookieName := strings.TrimSpace(parts[0])
		lowered := strings.ToLower(rawCookie)
		missing := make([]string, 0)
		if isHTTPS && !strings.Contains(lowered, "secure") {
			missing = append(missing, "Secure")
		}
		if !strings.Contains(lowered, "httponly") {
			missing = append(missing, "HttpOnly")
		}
		if !strings.Contains(lowered, "samesite") {
			missing = append(missing, "SameSite")
		}
		if len(missing) > 0 {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "HTTP-008",
				Title:       fmt.Sprintf("Cookie '%s' missing security flags", cookieName),
				Severity:    core.SeverityMedium,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("Cookie '%s' is missing: %s.", cookieName, strings.Join(missing, ", ")),
				Remediation: "Set Secure, HttpOnly, and SameSite attributes on session cookies.",
				Evidence:    map[string]string{"cookie": cookieName, "missing": strings.Join(missing, ", ")},
			})
		}
	}

	// flag verbose server or framework version headers
	for _, hdr := range versionHeaders {
		val := strings.TrimSpace(resp.Header.Get(hdr))
		if val != "" && versionNumRe.MatchString(val) {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "HTTP-009",
				Title:       fmt.Sprintf("Server version disclosure in '%s'", hdr),
				Severity:    core.SeverityInfo,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("Header '%s: %s' exposes software version details.", hdr, val),
				Remediation: "Remove or generalize Server / X-Powered-By version headers.",
				Evidence:    map[string]string{hdr: val},
			})
		}
	}

	return findings, nil
}
