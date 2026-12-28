package modules

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"caly/internal/core"
)

type pathProbe struct {
	path         string
	ruleID       string
	title        string
	severity     core.Severity
	remediation  string
	signature    string
	disallowHTML bool
}

var sensitiveProbes = []pathProbe{
	{"/.git/HEAD", "PATH-001", "Exposed .git repository metadata", core.SeverityCritical, "Block public access to .git directories and rotate exposed secrets.", "ref: refs/", true},
	{"/.env", "PATH-002", "Exposed .env configuration file", core.SeverityCritical, "Remove .env from web root, block dotfiles, and rotate credentials.", "=", true},
	{"/.env.production", "PATH-002B", "Exposed .env.production file", core.SeverityCritical, "Block access to environment files and rotate exposed credentials.", "=", true},
	{"/.DS_Store", "PATH-003", "Exposed macOS .DS_Store file", core.SeverityLow, "Exclude .DS_Store from deployments and block dotfile access.", "Bud1", true},
	{"/phpinfo.php", "PATH-004", "Exposed phpinfo() diagnostic page", core.SeverityMedium, "Delete phpinfo.php from public environments.", "PHP Version", false},
	{"/server-status", "PATH-005", "Exposed Apache server-status page", core.SeverityMedium, "Restrict /server-status to localhost or internal IPs.", "Apache Server Status", false},
	{"/swagger.json", "PATH-006", "Publicly accessible Swagger API spec", core.SeverityInfo, "Confirm whether API documentation is intended to be public.", `"paths"`, true},
	{"/openapi.json", "PATH-006B", "Publicly accessible OpenAPI spec", core.SeverityInfo, "Confirm whether OpenAPI schema is intended to be public.", `"openapi"`, true},
	{"/backup.zip", "PATH-007", "Exposed archive file (/backup.zip)", core.SeverityHigh, "Remove backup archives from publicly served folders.", "PK", true},
	{"/dump.sql", "PATH-007B", "Exposed SQL dump (/dump.sql)", core.SeverityCritical, "Remove SQL dumps from web roots immediately and audit data exposure.", "CREATE TABLE", true},
}

type ExposedPathsModule struct{}

func (m *ExposedPathsModule) Name() string        { return "exposed_paths" }
func (m *ExposedPathsModule) Description() string { return "Check exposed dotfiles, backups, API specs, robots.txt, and security.txt" }
func (m *ExposedPathsModule) SupportedTargets() []core.TargetKind {
	return []core.TargetKind{core.TargetDomain, core.TargetURL}
}
func (m *ExposedPathsModule) Profiles() []string       { return []string{"web", "recon", "full"} }
func (m *ExposedPathsModule) RequiresHostIP() bool     { return true }
func (m *ExposedPathsModule) DedupeByBaseDomain() bool { return false }

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (m *ExposedPathsModule) Run(ctx context.Context, target core.Target) ([]core.Finding, error) {
	if target.URL == "" {
		return nil, nil
	}

	base := strings.TrimRight(target.URL, "/")
	client := newAuditHTTPClient(ctx, 8*time.Second, false)

	// calibrate soft-404 baseline using a random nonexistent route
	canaryResp, err := doAuditRequest(ctx, client, http.MethodGet, target, base+"/caly-nonexistent-"+randomHex(6), nil)
	if err != nil {
		return nil, err
	}
	canaryBytes, _ := io.ReadAll(io.LimitReader(canaryResp.Body, 4096))
	canaryResp.Body.Close()
	canaryIs200 := canaryResp.StatusCode == http.StatusOK
	canaryBody := string(canaryBytes)
	// keep scheme selected by fallback if target responded over plain http
	if canaryResp.Request != nil && canaryResp.Request.URL != nil {
		base = canaryResp.Request.URL.Scheme + "://" + canaryResp.Request.URL.Host
	}

	findings := make([]core.Finding, 0)
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 5)

	for _, p := range sensitiveProbes {
		wg.Add(1)
		go func(probe pathProbe) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+probe.path, nil)
			if err != nil {
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				return
			}
			ctype := strings.ToLower(resp.Header.Get("Content-Type"))
			bodyText := string(bodyBytes)

			// filter spa soft-404 html catch-all pages
			if probe.disallowHTML && strings.Contains(ctype, "text/html") {
				return
			}
			if canaryIs200 && bodyText == canaryBody {
				return
			}
			if probe.signature != "" && !strings.Contains(bodyText, probe.signature) {
				return
			}

			mu.Lock()
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      probe.ruleID,
				Title:       probe.title,
				Severity:    probe.severity,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("GET %s%s returned 200 OK (%d bytes read).", base, probe.path, len(bodyBytes)),
				Remediation: probe.remediation,
				Evidence:    map[string]string{"path": probe.path, "content_type": ctype},
			})
			mu.Unlock()
		}(p)
	}
	wg.Wait()

	// check rfc 9116 security.txt
	secReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/.well-known/security.txt", nil)
	secFound := false
	if secResp, err := client.Do(secReq); err == nil {
		secBytes, _ := io.ReadAll(io.LimitReader(secResp.Body, 8192))
		secResp.Body.Close()
		if secResp.StatusCode == http.StatusOK && strings.Contains(strings.ToLower(string(secBytes)), "contact:") {
			secFound = true
		}
	}
	if !secFound {
		findings = append(findings, core.Finding{
			Module:      m.Name(),
			RuleID:      "PATH-008",
			Title:       "Missing /.well-known/security.txt",
			Severity:    core.SeverityInfo,
			Target:      target.Raw,
			Detail:      "No valid RFC 9116 security.txt found at /.well-known/security.txt.",
			Remediation: "Publish /.well-known/security.txt with Contact and Expires fields.",
		})
	}

	// inspect robots.txt for sensitive disallowed routes
	robReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/robots.txt", nil)
	if robResp, err := client.Do(robReq); err == nil {
		robBytes, _ := io.ReadAll(io.LimitReader(robResp.Body, 32768))
		robResp.Body.Close()
		if robResp.StatusCode == http.StatusOK {
			interesting := make([]string, 0)
			for _, line := range strings.Split(string(robBytes), "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(strings.ToLower(trimmed), "disallow:") {
					route := strings.TrimSpace(trimmed[len("disallow:"):])
					lowerRoute := strings.ToLower(route)
					for _, kw := range []string{"admin", "internal", "api", "debug", "backup", "private"} {
						if strings.Contains(lowerRoute, kw) {
							interesting = append(interesting, route)
							break
						}
					}
				}
			}
			if len(interesting) > 0 {
				if len(interesting) > 8 {
					interesting = interesting[:8]
				}
				findings = append(findings, core.Finding{
					Module:      m.Name(),
					RuleID:      "PATH-009",
					Title:       "Sensitive routes listed in robots.txt",
					Severity:    core.SeverityInfo,
					Target:      target.Raw,
					Detail:      fmt.Sprintf("robots.txt references sensitive paths: %s.", strings.Join(interesting, ", ")),
					Remediation: "Do not rely on robots.txt for access control; enforce auth server-side.",
					Evidence:    map[string]string{"disallowed": strings.Join(interesting, ", ")},
				})
			}
		}
	}

	return findings, nil
}
