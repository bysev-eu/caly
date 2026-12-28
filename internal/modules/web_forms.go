package modules

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/html"

	"caly/internal/core"
)

type htmlFormInfo struct {
	action      string
	method      string
	hasPassword bool
}

type htmlAuditSummary struct {
	forms            []htmlFormInfo
	externalNoSRI    []string
	mixedContent     []string
	unsafeBlankLinks int
}

func auditHTMLContent(rawHTML string) (htmlAuditSummary, error) {
	doc, err := html.Parse(strings.NewReader(rawHTML))
	if err != nil {
		return htmlAuditSummary{}, err
	}

	var summary htmlAuditSummary
	var walk func(n *html.Node, currentForm *htmlFormInfo)

	walk = func(n *html.Node, currentForm *htmlFormInfo) {
		nextForm := currentForm
		if n.Type == html.ElementNode {
			attrs := make(map[string]string, len(n.Attr))
			for _, a := range n.Attr {
				attrs[strings.ToLower(a.Key)] = a.Val
			}

			switch n.Data {
			case "form":
				method := strings.ToLower(attrs["method"])
				if method == "" {
					method = "get"
				}
				f := htmlFormInfo{action: attrs["action"], method: method}
				summary.forms = append(summary.forms, f)
				nextForm = &summary.forms[len(summary.forms)-1]
			case "input":
				if currentForm != nil && strings.ToLower(attrs["type"]) == "password" {
					currentForm.hasPassword = true
				}
			case "script":
				src := strings.TrimSpace(attrs["src"])
				if strings.HasPrefix(src, "http://") {
					summary.mixedContent = append(summary.mixedContent, src)
				}
				if (strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://")) && attrs["integrity"] == "" {
					summary.externalNoSRI = append(summary.externalNoSRI, src)
				}
			case "iframe", "link":
				ref := strings.TrimSpace(attrs["src"])
				if ref == "" {
					ref = strings.TrimSpace(attrs["href"])
				}
				if strings.HasPrefix(ref, "http://") {
					summary.mixedContent = append(summary.mixedContent, ref)
				}
			case "a":
				if strings.ToLower(attrs["target"]) == "_blank" {
					if !strings.Contains(strings.ToLower(attrs["rel"]), "noopener") {
						summary.unsafeBlankLinks++
					}
				}
			}
		}

		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, nextForm)
		}
	}

	walk(doc, nil)
	return summary, nil
}

type WebFormsModule struct{}

func (m *WebFormsModule) Name() string        { return "web_forms" }
func (m *WebFormsModule) Description() string { return "Audit HTML for mixed content, insecure forms, missing SRI, and link hygiene" }
func (m *WebFormsModule) SupportedTargets() []core.TargetKind {
	return []core.TargetKind{core.TargetDomain, core.TargetURL}
}
func (m *WebFormsModule) Profiles() []string       { return []string{"passive", "web", "full"} }
func (m *WebFormsModule) RequiresHostIP() bool     { return true }
func (m *WebFormsModule) DedupeByBaseDomain() bool { return false }

func (m *WebFormsModule) Run(ctx context.Context, target core.Target) ([]core.Finding, error) {
	if target.URL == "" {
		return nil, nil
	}

	client := newAuditHTTPClient(ctx, 10*time.Second, true)
	resp, err := doAuditRequest(ctx, client, http.MethodGet, target, target.URL, nil)
	if err != nil {
		return nil, err
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	resp.Body.Close()

	if !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
		return nil, nil
	}

	finalURL := resp.Request.URL.String()
	pageHost := strings.ToLower(resp.Request.URL.Hostname())
	isHTTPS := strings.HasPrefix(finalURL, "https://")

	summary, err := auditHTMLContent(string(bodyBytes))
	if err != nil {
		return nil, err
	}

	findings := make([]core.Finding, 0)

	// check mixed active content
	if isHTTPS && len(summary.mixedContent) > 0 {
		findings = append(findings, core.Finding{
			Module:      m.Name(),
			RuleID:      "HTML-001",
			Title:       "Mixed active content (http:// on https://)",
			Severity:    core.SeverityMedium,
			Target:      target.Raw,
			Detail:      fmt.Sprintf("Found %d insecure http:// asset(s) loaded on HTTPS.", len(summary.mixedContent)),
			Remediation: "Load all scripts, stylesheets, and iframes over HTTPS.",
			Evidence:    map[string]string{"sample": summary.mixedContent[0]},
		})
	}

	// check forms submitting over plain http
	for _, f := range summary.forms {
		if strings.HasPrefix(strings.ToLower(f.action), "http://") || (!isHTTPS && f.hasPassword) {
			sev := core.SeverityMedium
			if f.hasPassword {
				sev = core.SeverityHigh
			}
			act := f.action
			if act == "" {
				act = finalURL
			}
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "HTML-002",
				Title:       "Form submits data over cleartext HTTP",
				Severity:    sev,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("Form (method=%s, password=%v) targets '%s'.", f.method, f.hasPassword, act),
				Remediation: "Serve login and data forms over HTTPS and use relative or https:// actions.",
			})
		}
	}

	// check third-party scripts missing sri
	thirdParty := make([]string, 0)
	for _, src := range summary.externalNoSRI {
		u, err := url.Parse(src)
		if err == nil && strings.ToLower(u.Hostname()) != pageHost {
			thirdParty = append(thirdParty, src)
		}
	}
	if len(thirdParty) > 0 {
		findings = append(findings, core.Finding{
			Module:      m.Name(),
			RuleID:      "HTML-003",
			Title:       "Third-party scripts loaded without SRI",
			Severity:    core.SeverityLow,
			Target:      target.Raw,
			Detail:      fmt.Sprintf("%d third-party script(s) lack an integrity attribute.", len(thirdParty)),
			Remediation: "Add integrity='sha384-...' and crossorigin='anonymous' for static CDN scripts.",
			Evidence:    map[string]string{"sample": thirdParty[0]},
		})
	}

	// check target=_blank links missing rel=noopener
	if summary.unsafeBlankLinks > 0 {
		findings = append(findings, core.Finding{
			Module:      m.Name(),
			RuleID:      "HTML-004",
			Title:       "External links missing rel='noopener'",
			Severity:    core.SeverityInfo,
			Target:      target.Raw,
			Detail:      fmt.Sprintf("%d anchor tag(s) use target='_blank' without rel='noopener'.", summary.unsafeBlankLinks),
			Remediation: "Add rel='noopener noreferrer' to target='_blank' links.",
		})
	}

	return findings, nil
}
