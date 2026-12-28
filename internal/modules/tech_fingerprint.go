package modules

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"caly/internal/core"
)

var (
	metaGeneratorRe = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']`)
	sourceMapRe     = regexp.MustCompile(`sourceMappingURL=([^\s"'<>]+\.map)`)
)

type TechFingerprintModule struct{}

func (m *TechFingerprintModule) Name() string        { return "tech_fingerprint" }
func (m *TechFingerprintModule) Description() string { return "Passive stack, hosting, framework, and source map fingerprinting" }
func (m *TechFingerprintModule) SupportedTargets() []core.TargetKind {
	return []core.TargetKind{core.TargetDomain, core.TargetURL}
}
func (m *TechFingerprintModule) Profiles() []string       { return []string{"quick", "passive", "recon", "web", "full"} }
func (m *TechFingerprintModule) RequiresHostIP() bool     { return true }
func (m *TechFingerprintModule) DedupeByBaseDomain() bool { return false }

func (m *TechFingerprintModule) Run(ctx context.Context, target core.Target) ([]core.Finding, error) {
	if target.URL == "" {
		return nil, nil
	}

	client := newAuditHTTPClient(ctx, 10*time.Second, true)
	resp, err := doAuditRequest(ctx, client, http.MethodGet, target, target.URL, nil)
	if err != nil {
		return nil, err
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 100*1024))
	resp.Body.Close()

	body := string(bodyBytes)
	serverHdr := strings.ToLower(resp.Header.Get("Server"))
	detected := make(map[string]bool)
	findings := make([]core.Finding, 0)

	// infer hosting and reverse proxy
	if resp.Header.Get("X-Vercel-Id") != "" || serverHdr == "vercel" {
		detected["Vercel"] = true
	}
	if resp.Header.Get("CF-Ray") != "" || strings.Contains(serverHdr, "cloudflare") {
		detected["Cloudflare"] = true
	}
	if resp.Header.Get("X-Amz-Cf-Id") != "" {
		detected["AWS CloudFront"] = true
	}
	if strings.Contains(serverHdr, "nginx") {
		detected["Nginx"] = true
	}
	if strings.Contains(serverHdr, "caddy") {
		detected["Caddy"] = true
	}
	if xpb := strings.TrimSpace(resp.Header.Get("X-Powered-By")); xpb != "" {
		detected[xpb] = true
	}

	// infer frontend and cms frameworks from html markers
	if strings.Contains(body, "__NEXT_DATA__") || strings.Contains(body, "/_next/static/") {
		detected["Next.js"] = true
	}
	if strings.Contains(body, "__NUXT__") || strings.Contains(body, "/_nuxt/") {
		detected["Nuxt"] = true
	}
	if strings.Contains(body, "wp-content/") || strings.Contains(body, "wp-includes/") {
		detected["WordPress"] = true
	}
	if strings.Contains(body, "data-reactroot") || strings.Contains(body, "react-dom") {
		detected["React"] = true
	}
	if strings.Contains(body, "astro-island") {
		detected["Astro"] = true
	}

	// check generator meta tag
	if match := metaGeneratorRe.FindStringSubmatch(body); len(match) == 2 {
		gen := strings.TrimSpace(match[1])
		detected[gen] = true
		findings = append(findings, core.Finding{
			Module:      m.Name(),
			RuleID:      "TECH-001",
			Title:       "HTML generator meta tag exposed",
			Severity:    core.SeverityInfo,
			Target:      target.Raw,
			Detail:      fmt.Sprintf("Meta generator exposes '%s'.", gen),
			Remediation: "Remove the generator meta tag if you prefer minimizing version disclosure.",
		})
	}

	// check for public javascript source maps
	if maps := sourceMapRe.FindAllStringSubmatch(body, -1); len(maps) > 0 {
		findings = append(findings, core.Finding{
			Module:      m.Name(),
			RuleID:      "TECH-002",
			Title:       "JavaScript source map references found",
			Severity:    core.SeverityLow,
			Target:      target.Raw,
			Detail:      fmt.Sprintf("Found %d sourceMappingURL reference(s) in response.", len(maps)),
			Remediation: "Avoid publishing production JS source maps publicly unless intended.",
			Evidence:    map[string]string{"sample": maps[0][1]},
		})
	}

	if len(detected) > 0 {
		stack := make([]string, 0, len(detected))
		for k := range detected {
			stack = append(stack, k)
		}
		sort.Strings(stack)
		findings = append(findings, core.Finding{
			Module:   m.Name(),
			RuleID:   "TECH-INFO",
			Title:    "Detected technology stack",
			Severity: core.SeverityInfo,
			Target:   target.Raw,
			Detail:   strings.Join(stack, ", "),
			Evidence: map[string]string{"stack": strings.Join(stack, ", ")},
		})
	}

	return findings, nil
}
