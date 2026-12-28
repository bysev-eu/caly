package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"caly/internal/core"
)

var (
	openAPICandidatePaths = []string{"/openapi.json", "/swagger.json", "/v3/api-docs", "/openapi.yaml"}
	openAPIRepoFilenames  = map[string]bool{
		"openapi.json": true,
		"openapi.yaml": true,
		"openapi.yml":  true,
		"swagger.json": true,
		"swagger.yaml": true,
		"swagger.yml":  true,
	}
	sensitiveQueryParams = []string{"password", "passwd", "secret", "token", "api_key", "apikey", "access_token", "auth", "jwt"}
	writeHTTPMethods     = map[string]bool{"post": true, "put": true, "patch": true, "delete": true}
)

type openAPISpec struct {
	OpenAPI string `json:"openapi" yaml:"openapi"`
	Swagger string `json:"swagger" yaml:"swagger"`
	Info    struct {
		Title   string `json:"title" yaml:"title"`
		Version string `json:"version" yaml:"version"`
	} `json:"info" yaml:"info"`
	Schemes []string `json:"schemes" yaml:"schemes"`
	Servers []struct {
		URL string `json:"url" yaml:"url"`
	} `json:"servers" yaml:"servers"`
	Security            []map[string][]string       `json:"security" yaml:"security"`
	SecurityDefinitions map[string]any              `json:"securityDefinitions" yaml:"securityDefinitions"`
	Components          struct {
		SecuritySchemes map[string]any `json:"securitySchemes" yaml:"securitySchemes"`
	} `json:"components" yaml:"components"`
	Paths map[string]map[string]openAPIOperation `json:"paths" yaml:"paths"`
}

type openAPIOperation struct {
	Security   *[]map[string][]string `json:"security" yaml:"security"`
	Parameters []struct {
		Name string `json:"name" yaml:"name"`
		In   string `json:"in" yaml:"in"`
	} `json:"parameters" yaml:"parameters"`
}

func parseOpenAPISpec(raw []byte) (*openAPISpec, bool) {
	var spec openAPISpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		if err := yaml.Unmarshal(raw, &spec); err != nil {
			return nil, false
		}
	}
	if spec.OpenAPI == "" && spec.Swagger == "" {
		return nil, false
	}
	if len(spec.Paths) == 0 {
		return nil, false
	}
	return &spec, true
}

func auditOpenAPISpec(moduleName, targetRaw, sourceLabel string, spec *openAPISpec) []core.Finding {
	findings := make([]core.Finding, 0)

	specVer := spec.OpenAPI
	if specVer == "" {
		specVer = "swagger " + spec.Swagger
	}

	// check cleartext http:// servers or swagger schemes
	insecureServers := make([]string, 0)
	for _, srv := range spec.Servers {
		u := strings.ToLower(strings.TrimSpace(srv.URL))
		if strings.HasPrefix(u, "http://") && !strings.Contains(u, "localhost") && !strings.Contains(u, "127.0.0.1") {
			insecureServers = append(insecureServers, srv.URL)
		}
	}
	for _, sc := range spec.Schemes {
		if strings.EqualFold(strings.TrimSpace(sc), "http") {
			insecureServers = append(insecureServers, "scheme:http")
		}
	}
	if len(insecureServers) > 0 {
		findings = append(findings, core.Finding{
			Module:      moduleName,
			RuleID:      "API-001",
			Title:       "OpenAPI spec declares cleartext HTTP server",
			Severity:    core.SeverityMedium,
			Target:      targetRaw,
			Detail:      fmt.Sprintf("%s allows non-TLS endpoint(s): %s.", sourceLabel, strings.Join(insecureServers, ", ")),
			Remediation: "Use https:// exclusively in OpenAPI servers / Swagger schemes for non-local environments.",
			Evidence:    map[string]string{"source": sourceLabel, "servers": strings.Join(insecureServers, ", ")},
		})
	}

	hasSchemes := len(spec.Components.SecuritySchemes) > 0 || len(spec.SecurityDefinitions) > 0
	hasGlobalSecurity := len(spec.Security) > 0

	writeOps := 0
	unauthWritePaths := make([]string, 0)
	sensitiveParams := make([]string, 0)

	pathKeys := make([]string, 0, len(spec.Paths))
	for p := range spec.Paths {
		pathKeys = append(pathKeys, p)
	}
	sort.Strings(pathKeys)

	for _, p := range pathKeys {
		methods := spec.Paths[p]
		for method, op := range methods {
			lowerMethod := strings.ToLower(method)
			if writeHTTPMethods[lowerMethod] {
				writeOps++
				explicitlyEmpty := op.Security != nil && len(*op.Security) == 0
				missingAuth := op.Security == nil && !hasGlobalSecurity
				if explicitlyEmpty || missingAuth {
					unauthWritePaths = append(unauthWritePaths, strings.ToUpper(lowerMethod)+" "+p)
				}
			}
			for _, param := range op.Parameters {
				inLoc := strings.ToLower(param.In)
				if inLoc != "query" && inLoc != "path" {
					continue
				}
				lowerName := strings.ToLower(param.Name)
				for _, kw := range sensitiveQueryParams {
					if strings.Contains(lowerName, kw) {
						sensitiveParams = append(sensitiveParams, fmt.Sprintf("%s %s (%s:%s)", strings.ToUpper(lowerMethod), p, inLoc, param.Name))
						break
					}
				}
			}
		}
	}

	if !hasSchemes && writeOps > 0 {
		findings = append(findings, core.Finding{
			Module:      moduleName,
			RuleID:      "API-002",
			Title:       "OpenAPI spec defines no security schemes",
			Severity:    core.SeverityMedium,
			Target:      targetRaw,
			Detail:      fmt.Sprintf("%s declares %d write endpoint(s) without any securitySchemes/securityDefinitions.", sourceLabel, writeOps),
			Remediation: "Declare authentication schemes (OAuth2, Bearer JWT, API key) and apply them to protected endpoints.",
			Evidence:    map[string]string{"source": sourceLabel, "write_ops": strconv.Itoa(writeOps)},
		})
	} else if len(unauthWritePaths) > 0 {
		sample := unauthWritePaths
		if len(sample) > 5 {
			sample = sample[:5]
		}
		findings = append(findings, core.Finding{
			Module:      moduleName,
			RuleID:      "API-004",
			Title:       fmt.Sprintf("Unauthenticated write operation(s) in OpenAPI (%d)", len(unauthWritePaths)),
			Severity:    core.SeverityMedium,
			Target:      targetRaw,
			Detail:      fmt.Sprintf("%s has write endpoints without security requirements: %s.", sourceLabel, strings.Join(sample, ", ")),
			Remediation: "Define global security or per-operation security requirements on all state-changing endpoints.",
			Evidence:    map[string]string{"source": sourceLabel, "sample": strings.Join(sample, ", ")},
		})
	}

	if len(sensitiveParams) > 0 {
		sample := sensitiveParams
		if len(sample) > 5 {
			sample = sample[:5]
		}
		findings = append(findings, core.Finding{
			Module:      moduleName,
			RuleID:      "API-003",
			Title:       "Sensitive parameter passed in URL query/path",
			Severity:    core.SeverityLow,
			Target:      targetRaw,
			Detail:      fmt.Sprintf("%s exposes sensitive data in URLs (logged by proxies/browsers): %s.", sourceLabel, strings.Join(sample, ", ")),
			Remediation: "Pass tokens, secrets, and credentials in HTTP Authorization headers or request bodies instead of query/path params.",
			Evidence:    map[string]string{"source": sourceLabel, "sample": strings.Join(sample, ", ")},
		})
	}

	title := spec.Info.Title
	if title == "" {
		title = sourceLabel
	}
	findings = append(findings, core.Finding{
		Module:   moduleName,
		RuleID:   "API-INFO",
		Title:    fmt.Sprintf("OpenAPI spec audited: %s", title),
		Severity: core.SeverityInfo,
		Target:   targetRaw,
		Detail:   fmt.Sprintf("Parsed %s (%s) with %d path(s) from %s.", title, specVer, len(spec.Paths), sourceLabel),
		Evidence: map[string]string{"source": sourceLabel, "version": specVer, "paths": strconv.Itoa(len(spec.Paths))},
	})

	return findings
}

type OpenApiAuditModule struct{}

func (m *OpenApiAuditModule) Name() string        { return "openapi_audit" }
func (m *OpenApiAuditModule) Description() string { return "Audit OpenAPI/Swagger specs (live or local repo) for auth, HTTP, and URL secret issues" }
func (m *OpenApiAuditModule) SupportedTargets() []core.TargetKind {
	return []core.TargetKind{core.TargetDomain, core.TargetURL, core.TargetRepo}
}
func (m *OpenApiAuditModule) Profiles() []string       { return []string{"web", "code", "full"} }
func (m *OpenApiAuditModule) RequiresHostIP() bool     { return true }
func (m *OpenApiAuditModule) DedupeByBaseDomain() bool { return false }

func (m *OpenApiAuditModule) Run(ctx context.Context, target core.Target) ([]core.Finding, error) {
	if target.Kind == core.TargetRepo {
		return m.runRepo(ctx, target)
	}
	return m.runRemote(ctx, target)
}

func (m *OpenApiAuditModule) runRepo(ctx context.Context, target core.Target) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)
	checked := 0
	err := filepath.WalkDir(target.Path, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || ctx.Err() != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !openAPIRepoFilenames[strings.ToLower(d.Name())] || checked >= 5 {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 2*1024*1024 {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		if spec, ok := parseOpenAPISpec(raw); ok {
			checked++
			rel, err := filepath.Rel(target.Path, p)
			if err != nil {
				rel = d.Name()
			}
			findings = append(findings, auditOpenAPISpec(m.Name(), target.Raw, filepath.ToSlash(rel), spec)...)
		}
		return nil
	})
	return findings, err
}

func (m *OpenApiAuditModule) runRemote(ctx context.Context, target core.Target) ([]core.Finding, error) {
	if target.URL == "" {
		return nil, nil
	}
	client := newAuditHTTPClient(ctx, 8*time.Second, true)
	base := strings.TrimRight(target.URL, "/")

	candidates := make([]string, 0, len(openAPICandidatePaths)+1)
	lowerURL := strings.ToLower(target.URL)
	if strings.HasSuffix(lowerURL, ".json") || strings.HasSuffix(lowerURL, ".yaml") || strings.HasSuffix(lowerURL, ".yml") {
		candidates = append(candidates, target.URL)
	} else {
		for _, p := range openAPICandidatePaths {
			candidates = append(candidates, base+p)
		}
	}

	for _, u := range candidates {
		resp, err := doAuditRequest(ctx, client, http.MethodGet, target, u, nil)
		if err != nil {
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		if spec, ok := parseOpenAPISpec(raw); ok {
			return auditOpenAPISpec(m.Name(), target.Raw, u, spec), nil
		}
	}
	return nil, nil
}
