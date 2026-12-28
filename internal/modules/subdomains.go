package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"caly/internal/core"
)

// common cloud cname targets where nxdomain may signal a dangling dns record
var takeoverCNAMEHints = []string{
	"github.io",
	"herokuapp.com",
	"s3.amazonaws.com",
	"azurewebsites.net",
	"cloudfront.net",
	"vercel-dns.com",
	"netlify.app",
	"pantheonsite.io",
}

type SubdomainsModule struct{}

func (m *SubdomainsModule) Name() string        { return "subdomains" }
func (m *SubdomainsModule) Description() string { return "Passive subdomain discovery (CertSpotter, crt.sh, HackerTarget) + dangling CNAME check" }
func (m *SubdomainsModule) SupportedTargets() []core.TargetKind {
	return []core.TargetKind{core.TargetDomain, core.TargetURL}
}
func (m *SubdomainsModule) Profiles() []string       { return []string{"passive", "recon", "dns", "full"} }
func (m *SubdomainsModule) RequiresHostIP() bool     { return false }
func (m *SubdomainsModule) DedupeByBaseDomain() bool { return true }

func extractValidSubs(rawNames []string, baseDomain string) []string {
	seen := make(map[string]bool)
	suffix := "." + baseDomain
	for _, raw := range rawNames {
		cleaned := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "*.")
		if strings.HasSuffix(cleaned, suffix) && cleaned != baseDomain {
			seen[cleaned] = true
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func queryCertSpotter(ctx context.Context, client *http.Client, base string) (bool, []string) {
	u := fmt.Sprintf("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names", base)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false, nil
	}
	req.Header.Set("User-Agent", "caly/"+core.Version)
	resp, err := client.Do(req)
	if err != nil {
		return false, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, nil
	}

	var entries []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return false, nil
	}
	raw := make([]string, 0)
	for _, e := range entries {
		raw = append(raw, e.DNSNames...)
	}
	return true, extractValidSubs(raw, base)
}

func queryCrtSh(ctx context.Context, client *http.Client, base string) (bool, []string) {
	u := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", base)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false, nil
	}
	req.Header.Set("User-Agent", "caly/"+core.Version)
	resp, err := client.Do(req)
	if err != nil {
		return false, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, nil
	}

	var entries []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return false, nil
	}
	raw := make([]string, 0)
	for _, e := range entries {
		raw = append(raw, strings.Split(e.NameValue, "\n")...)
	}
	return true, extractValidSubs(raw, base)
}

func queryHackerTarget(ctx context.Context, client *http.Client, base string) (bool, []string) {
	u := fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", base)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false, nil
	}
	req.Header.Set("User-Agent", "caly/"+core.Version)
	resp, err := client.Do(req)
	if err != nil {
		return false, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	text := strings.TrimSpace(string(body))
	if text == "" || strings.HasPrefix(strings.ToLower(text), "error") {
		return true, nil
	}
	raw := make([]string, 0)
	for _, line := range strings.Split(text, "\n") {
		if host, _, ok := strings.Cut(line, ","); ok {
			raw = append(raw, host)
		}
	}
	return true, extractValidSubs(raw, base)
}

func checkDanglingCNAME(ctx context.Context, sub string) string {
	// using miekg/dns for fast cname + nxdomain verification
	cname := lookupCNAME(ctx, sub)
	if cname == "" || cname == strings.ToLower(sub) {
		return ""
	}
	matchedHint := false
	for _, hint := range takeoverCNAMEHints {
		if strings.Contains(cname, hint) {
			matchedHint = true
			break
		}
	}
	if !matchedHint {
		return ""
	}
	if isNXDOMAIN(ctx, cname) {
		return cname
	}
	return ""
}

func (m *SubdomainsModule) discoverWithSources(ctx context.Context, base string) ([]string, []string) {
	client := &http.Client{Timeout: 6 * time.Second}
	foundSet := make(map[string]bool)
	usedSources := make([]string, 0)

	sources := []struct {
		label string
		fn    func(context.Context, *http.Client, string) (bool, []string)
	}{
		{"certspotter", queryCertSpotter},
		{"crt.sh", queryCrtSh},
		{"hackertarget", queryHackerTarget},
	}

	for _, src := range sources {
		ok, subs := src.fn(ctx, client, base)
		if ok {
			usedSources = append(usedSources, src.label)
			for _, s := range subs {
				foundSet[s] = true
			}
			if len(foundSet) > 0 {
				break
			}
		}
	}

	out := make([]string, 0, len(foundSet))
	for s := range foundSet {
		out = append(out, s)
	}
	sort.Strings(out)
	return out, usedSources
}

// DiscoverSubdomains implements core.SubdomainDiscoverer for --expand-subdomains.
func (m *SubdomainsModule) DiscoverSubdomains(ctx context.Context, baseDomain string) ([]string, error) {
	subs, _ := m.discoverWithSources(ctx, baseDomain)
	return subs, nil
}

func (m *SubdomainsModule) Run(ctx context.Context, target core.Target) ([]core.Finding, error) {
	if target.Host == "" {
		return nil, nil
	}

	base := target.BaseDomain()
	subs, usedSources := m.discoverWithSources(ctx, base)

	sourceNote := "none reachable"
	if len(usedSources) > 0 {
		sourceNote = strings.Join(usedSources, ", ")
	}

	sample := subs
	if len(sample) > 15 {
		sample = sample[:15]
	}
	detail := fmt.Sprintf("No additional subdomains found (sources checked: %s).", sourceNote)
	if len(subs) > 0 {
		detail = fmt.Sprintf("%s (source: %s)", strings.Join(sample, ", "), sourceNote)
	}

	findings := []core.Finding{
		{
			Module:   m.Name(),
			RuleID:   "SUB-INFO",
			Title:    fmt.Sprintf("Passive subdomains discovered (%d)", len(subs)),
			Severity: core.SeverityInfo,
			Target:   target.Raw,
			Detail:   detail,
			Evidence: map[string]string{
				"count":   strconv.Itoa(len(subs)),
				"sources": sourceNote,
				"sample":  strings.Join(sample, ", "),
			},
		},
	}

	// check a bounded sample concurrently for dangling cloud cnames
	limit := len(subs)
	if limit > 25 {
		limit = 25
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 5)

	for _, sub := range subs[:limit] {
		wg.Add(1)
		go func(s string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			if dangling := checkDanglingCNAME(ctx, s); dangling != "" {
				mu.Lock()
				findings = append(findings, core.Finding{
					Module:      m.Name(),
					RuleID:      "SUB-001",
					Title:       fmt.Sprintf("Potential dangling CNAME on %s", s),
					Severity:    core.SeverityHigh,
					Target:      target.Raw,
					Detail:      fmt.Sprintf("%s has a CNAME to '%s', which returns NXDOMAIN.", s, dangling),
					Remediation: "Remove the stale DNS CNAME record or reclaim the target cloud resource.",
					Evidence:    map[string]string{"subdomain": s, "cname": dangling},
				})
				mu.Unlock()
			}
		}(sub)
	}
	wg.Wait()

	return findings, nil
}
