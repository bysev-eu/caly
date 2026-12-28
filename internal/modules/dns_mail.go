package modules

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"caly/internal/core"
)

// common dkim selectors used by major mail providers
var commonDKIMSelectors = []string{
	"default", "google", "selector1", "selector2",
	"k1", "mail", "dkim", "resend", "s1", "s2",
}

type DnsMailModule struct{}

func (m *DnsMailModule) Name() string        { return "dns_mail" }
func (m *DnsMailModule) Description() string { return "Check DNS email auth (SPF, DMARC, DKIM), CAA, and DNSSEC with subdomain inheritance" }
func (m *DnsMailModule) SupportedTargets() []core.TargetKind {
	return []core.TargetKind{core.TargetDomain, core.TargetURL}
}
func (m *DnsMailModule) Profiles() []string       { return []string{"quick", "passive", "dns", "full"} }
func (m *DnsMailModule) RequiresHostIP() bool     { return false }
func (m *DnsMailModule) DedupeByBaseDomain() bool { return false }

func (m *DnsMailModule) Run(ctx context.Context, target core.Target) ([]core.Finding, error) {
	if target.Host == "" {
		return nil, nil
	}

	host := target.Host
	base := target.BaseDomain()
	isSub := target.IsSubdomain()
	findings := make([]core.Finding, 0)

	// check spf record (on subdomains, only require spf if MX exists)
	spfRecords := filterPrefix(lookupTXT(ctx, host), "v=spf1")

	if len(spfRecords) == 0 {
		if !isSub || hasMXRecord(ctx, host) {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "DNS-001",
				Title:       "Missing SPF record",
				Severity:    core.SeverityMedium,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("No TXT record starting with 'v=spf1' found for %s.", host),
				Remediation: "Publish an SPF TXT record authorizing only your legitimate mail senders.",
			})
		}
	} else if len(spfRecords) > 1 {
		findings = append(findings, core.Finding{
			Module:      m.Name(),
			RuleID:      "DNS-002",
			Title:       "Multiple SPF records found",
			Severity:    core.SeverityMedium,
			Target:      target.Raw,
			Detail:      fmt.Sprintf("Found %d SPF records on %s; RFC 7208 allows only one.", len(spfRecords), host),
			Remediation: "Merge all SPF rules into a single TXT record.",
			Evidence:    map[string]string{"spf_records": strings.Join(spfRecords, " | ")},
		})
	} else {
		spf := spfRecords[0]
		if strings.Contains(spf, "+all") {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "DNS-003",
				Title:       "Permissive SPF policy (+all)",
				Severity:    core.SeverityHigh,
				Target:      target.Raw,
				Detail:      "SPF ends with '+all', allowing any server to send mail for this domain.",
				Remediation: "Replace '+all' with '~all' (softfail) or '-all' (hardfail).",
				Evidence:    map[string]string{"spf": spf},
			})
		} else if strings.Contains(spf, "?all") {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "DNS-003B",
				Title:       "Neutral SPF policy (?all)",
				Severity:    core.SeverityLow,
				Target:      target.Raw,
				Detail:      "SPF ends with '?all', which provides no spoofing protection.",
				Remediation: "Switch '?all' to '~all' or '-all'.",
				Evidence:    map[string]string{"spf": spf},
			})
		}
	}

	// check dmarc with organizational domain inheritance (rfc 7489)
	dmarcRecords := filterPrefix(lookupTXT(ctx, "_dmarc."+host), "v=dmarc1")
	dmarcSource := host
	inheritedDMARC := false
	if len(dmarcRecords) == 0 && isSub {
		dmarcRecords = filterPrefix(lookupTXT(ctx, "_dmarc."+base), "v=dmarc1")
		dmarcSource = base
		inheritedDMARC = true
	}

	if len(dmarcRecords) == 0 {
		if core.ShouldReportZoneFinding(ctx, target, "DNS-004") {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "DNS-004",
				Title:       "Missing DMARC record",
				Severity:    core.SeverityMedium,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("No DMARC TXT record found at _dmarc.%s (or parent %s).", host, base),
				Remediation: "Add a _dmarc TXT record starting with p=none then upgrade to p=quarantine or p=reject.",
			})
		}
	} else {
		rec := strings.ToLower(dmarcRecords[0])
		if strings.Contains(rec, "p=none") {
			if !inheritedDMARC || core.ShouldReportZoneFinding(ctx, target, "DNS-005") {
				findings = append(findings, core.Finding{
					Module:      m.Name(),
					RuleID:      "DNS-005",
					Title:       "DMARC policy in monitoring mode (p=none)",
					Severity:    core.SeverityLow,
					Target:      target.Raw,
					Detail:      fmt.Sprintf("DMARC on %s is present but does not reject or quarantine spoofed mail.", dmarcSource),
					Remediation: "Upgrade DMARC policy to p=quarantine or p=reject.",
					Evidence:    map[string]string{"dmarc": dmarcRecords[0], "zone": dmarcSource},
				})
			}
		}
		if !strings.Contains(rec, "rua=") {
			if !inheritedDMARC || core.ShouldReportZoneFinding(ctx, target, "DNS-005B") {
				findings = append(findings, core.Finding{
					Module:      m.Name(),
					RuleID:      "DNS-005B",
					Title:       "DMARC missing aggregate reporting (rua)",
					Severity:    core.SeverityInfo,
					Target:      target.Raw,
					Detail:      fmt.Sprintf("DMARC record on %s has no 'rua=' reporting address.", dmarcSource),
					Remediation: "Add 'rua=mailto:dmarc@yourdomain' to monitor spoofing attempts.",
					Evidence:    map[string]string{"dmarc": dmarcRecords[0]},
				})
			}
		}
	}

	// check caa with parent inheritance (rfc 8659)
	if ok, _ := hasCAAWithInheritance(ctx, host); !ok {
		if core.ShouldReportZoneFinding(ctx, target, "DNS-006") {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "DNS-006",
				Title:       "Missing CAA record",
				Severity:    core.SeverityLow,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("No CAA record found for %s (or parent %s) to restrict certificate authorities.", host, base),
				Remediation: "Publish a CAA record on the apex domain specifying allowed CAs (e.g. letsencrypt.org).",
			})
		}
	}

	// check dnssec presence on host or apex domain
	if !hasDNSKEY(ctx, host) && (!isSub || !hasDNSKEY(ctx, base)) {
		if core.ShouldReportZoneFinding(ctx, target, "DNS-007") {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "DNS-007",
				Title:       "DNSSEC not detected",
				Severity:    core.SeverityInfo,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("No DNSKEY record returned for %s.", base),
				Remediation: "Enable DNSSEC at your DNS provider and registrar if supported.",
			})
		}
	}

	// probe common dkim selectors concurrently on apex domain
	if !isSub {
		foundSelectors := probeDKIMSelectors(ctx, host)
		if len(foundSelectors) > 0 {
			findings = append(findings, core.Finding{
				Module:   m.Name(),
				RuleID:   "DNS-INFO",
				Title:    "DKIM selectors detected",
				Severity: core.SeverityInfo,
				Target:   target.Raw,
				Detail:   fmt.Sprintf("Active DKIM selectors found: %s.", strings.Join(foundSelectors, ", ")),
				Evidence: map[string]string{"selectors": strings.Join(foundSelectors, ", ")},
			})
		}
	}

	return findings, nil
}

func probeDKIMSelectors(ctx context.Context, host string) []string {
	found := make([]string, 0)
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 5)

	for _, sel := range commonDKIMSelectors {
		wg.Add(1)
		go func(selector string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			recs := lookupTXT(ctx, selector+"._domainkey."+host)
			for _, r := range recs {
				l := strings.ToLower(r)
				if strings.Contains(l, "v=dkim1") || strings.Contains(l, "p=") {
					mu.Lock()
					found = append(found, selector)
					mu.Unlock()
					return
				}
			}
		}(sel)
	}
	wg.Wait()
	sort.Strings(found)
	return found
}

func filterPrefix(records []string, prefix string) []string {
	out := make([]string, 0)
	for _, r := range records {
		if strings.HasPrefix(strings.ToLower(r), prefix) {
			out = append(out, r)
		}
	}
	return out
}
