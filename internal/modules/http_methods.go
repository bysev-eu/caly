package modules

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"caly/internal/core"
)

var riskyMethods = map[string]bool{
	"TRACE":    true,
	"PUT":      true,
	"DELETE":   true,
	"PROPFIND": true,
}

type HttpMethodsModule struct{}

func (m *HttpMethodsModule) Name() string        { return "http_methods" }
func (m *HttpMethodsModule) Description() string { return "Audit allowed HTTP methods (OPTIONS, TRACE, PUT, DELETE, PROPFIND)" }
func (m *HttpMethodsModule) SupportedTargets() []core.TargetKind {
	return []core.TargetKind{core.TargetDomain, core.TargetURL}
}
func (m *HttpMethodsModule) Profiles() []string       { return []string{"web", "full"} }
func (m *HttpMethodsModule) RequiresHostIP() bool     { return true }
func (m *HttpMethodsModule) DedupeByBaseDomain() bool { return false }

func (m *HttpMethodsModule) Run(ctx context.Context, target core.Target) ([]core.Finding, error) {
	if target.URL == "" {
		return nil, nil
	}

	client := newAuditHTTPClient(ctx, 8*time.Second, false)
	findings := make([]core.Finding, 0)

	// inspect advertised methods via options
	optResp, err := doAuditRequest(ctx, client, http.MethodOptions, target, target.URL, nil)
	if err != nil {
		return nil, err
	}
	optResp.Body.Close()

	allowHdr := optResp.Header.Get("Allow")
	if allowHdr == "" {
		allowHdr = optResp.Header.Get("Access-Control-Allow-Methods")
	}
	riskyFound := make([]string, 0)
	for _, part := range strings.Split(allowHdr, ",") {
		verb := strings.ToUpper(strings.TrimSpace(part))
		if riskyMethods[verb] {
			riskyFound = append(riskyFound, verb)
		}
	}
	sort.Strings(riskyFound)

	if len(riskyFound) > 0 {
		findings = append(findings, core.Finding{
			Module:      m.Name(),
			RuleID:      "METH-001",
			Title:       "Risky HTTP methods advertised in Allow header",
			Severity:    core.SeverityLow,
			Target:      target.Raw,
			Detail:      fmt.Sprintf("OPTIONS advertises: %s.", strings.Join(riskyFound, ", ")),
			Remediation: "Disable unused HTTP verbs on your web server or API gateway.",
			Evidence:    map[string]string{"allow": allowHdr},
		})
	}

	// directly probe trace for cross-site tracing (xst)
	if traceResp, err := doAuditRequest(ctx, client, http.MethodTrace, target, target.URL, nil); err == nil {
		traceResp.Body.Close()
		ctype := strings.ToLower(traceResp.Header.Get("Content-Type"))
		if traceResp.StatusCode == http.StatusOK && strings.Contains(ctype, "message/http") {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "METH-002",
				Title:       "HTTP TRACE method enabled",
				Severity:    core.SeverityMedium,
				Target:      target.Raw,
				Detail:      "Server responded 200 OK with message/http to a TRACE request.",
				Remediation: "Disable the TRACE HTTP method in server configuration.",
			})
		}
	}

	return findings, nil
}
