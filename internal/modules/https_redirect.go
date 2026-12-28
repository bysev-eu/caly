package modules

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"caly/internal/core"
)

type HttpsRedirectModule struct{}

func (m *HttpsRedirectModule) Name() string        { return "https_redirect" }
func (m *HttpsRedirectModule) Description() string { return "Verify HTTP-to-HTTPS redirect enforcement and redirect chain hygiene" }
func (m *HttpsRedirectModule) SupportedTargets() []core.TargetKind {
	return []core.TargetKind{core.TargetDomain, core.TargetURL}
}
func (m *HttpsRedirectModule) Profiles() []string       { return []string{"quick", "web", "full"} }
func (m *HttpsRedirectModule) RequiresHostIP() bool     { return true }
func (m *HttpsRedirectModule) DedupeByBaseDomain() bool { return false }

func (m *HttpsRedirectModule) Run(ctx context.Context, target core.Target) ([]core.Finding, error) {
	if target.Host == "" {
		return nil, nil
	}

	httpURL := fmt.Sprintf("http://%s/", target.Host)
	findings := make([]core.Finding, 0)

	// test plain http without following redirects
	noFollow := newAuditHTTPClient(ctx, 8*time.Second, false)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, httpURL, nil)
	if err != nil {
		return nil, err
	}
	first, err := noFollow.Do(req)
	if err != nil {
		// port 80 closed is fine for https-only hosts
		return nil, nil
	}
	defer first.Body.Close()

	switch first.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		loc := first.Header.Get("Location")
		if !strings.HasPrefix(strings.ToLower(loc), "https://") {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "REDIR-001",
				Title:       "HTTP does not redirect directly to HTTPS",
				Severity:    core.SeverityMedium,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("%s returned %d -> '%s'.", httpURL, first.StatusCode, loc),
				Remediation: "Redirect HTTP traffic directly to the final HTTPS URL using 301 or 308.",
				Evidence:    map[string]string{"status": strconv.Itoa(first.StatusCode), "location": loc},
			})
		} else if first.StatusCode == http.StatusFound || first.StatusCode == http.StatusTemporaryRedirect {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "REDIR-002",
				Title:       "Temporary redirect used for HTTP-to-HTTPS",
				Severity:    core.SeverityInfo,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("%s uses temporary status %d instead of permanent 301/308.", httpURL, first.StatusCode),
				Remediation: "Use 301 or 308 permanent redirects for HTTPS upgrades.",
			})
		}
	default:
		if first.StatusCode < 400 {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "REDIR-003",
				Title:       "Cleartext HTTP served without HTTPS redirect",
				Severity:    core.SeverityHigh,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("%s responded with HTTP %d instead of redirecting to HTTPS.", httpURL, first.StatusCode),
				Remediation: "Force HTTPS redirection at the edge or reverse proxy.",
				Evidence:    map[string]string{"status": strconv.Itoa(first.StatusCode)},
			})
		}
	}

	// count total redirect hops
	hops := 0
	followClient := newAuditHTTPClient(ctx, 8*time.Second, true)
	followClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		hops = len(via)
		return checkRedirect(req, via)
	}
	req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, httpURL, nil)
	resp2, err := followClient.Do(req2)
	var off *core.OffTargetError
	if errors.As(err, &off) {
		findings = append(findings, core.Finding{
			Module:      m.Name(),
			RuleID:      "REDIR-005",
			Title:       "Redirects to another host (not audited)",
			Severity:    core.SeverityInfo,
			Target:      target.Raw,
			Detail:      err.Error(),
			Remediation: "Audit that host separately, only if you are allowed to.",
		})
	}
	if resp2 != nil && err == nil {
		resp2.Body.Close()
		if hops > 3 {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "REDIR-004",
				Title:       fmt.Sprintf("Long redirect chain (%d hops)", hops),
				Severity:    core.SeverityLow,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("Following %s took %d redirects to reach %s.", httpURL, hops, resp2.Request.URL.String()),
				Remediation: "Collapse intermediate redirects directly to the canonical HTTPS URL.",
			})
		}
	}

	return findings, nil
}
