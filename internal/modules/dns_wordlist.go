package modules

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/miekg/dns"

	"caly/internal/core"
)

var commonSubdomainLabels = strings.Fields(`
	www www1 www2 web m mobile wap api api1 api2 rest graphql
	ws gateway gw app apps my account accounts client clients customer admin
	administrator panel cpanel whm plesk manage manager console backoffice bo dashboard portal
	intranet extranet internal auth sso login signin id identity oauth ldap secure
	dev dev1 dev2 develop development staging stage stg preprod preproduction prod production
	test test1 test2 testing qa uat demo beta alpha sandbox lab labs
	old new v1 v2 next preview git gitea gitlab svn repo code
	ci cd jenkins drone runner build deploy registry docker harbor k8s kube
	portainer proxmox traefik nginx proxy lb vps vps1 vps2 server server1 server2
	srv srv1 node node1 host cloud nas home box pi mail mail1
	mail2 webmail smtp imap pop pop3 mx mx1 mx2 autodiscover autoconfig email
	newsletter vpn remote ssh sftp ftp rdp bastion wireguard tunnel ns ns1
	ns2 dns ntp db database mysql postgres redis mongo elastic phpmyadmin pma
	adminer cdn static assets img images media files upload uploads download downloads
	share drive storage s3 backup backups status monitor monitoring metrics grafana prometheus
	kibana logs sentry uptime stats analytics matomo docs doc wiki help support
	kb faq blog news forum community chat meet video stream shop store
	pay payment billing checkout check search link links go short calendar crm
	erp jira confluence redmine nextcloud vault bitwarden plex jellyfin mc minecraft bot
	discord ipv4 ipv6
`)

var sensitiveLabels = map[string]bool{
	"admin":      true,
	"dev":        true,
	"staging":    true,
	"stage":      true,
	"test":       true,
	"sandbox":    true,
	"internal":   true,
	"jenkins":    true,
	"grafana":    true,
	"kibana":     true,
	"proxmox":    true,
	"portainer":  true,
	"backup":     true,
	"adminer":    true,
	"pma":        true,
	"phpmyadmin": true,
	"uat":        true,
	"preprod":    true,
	"dashboard":  true,
}

type DnsWordlistModule struct{}

func (m *DnsWordlistModule) Name() string { return "dns_wordlist" }
func (m *DnsWordlistModule) Description() string {
	return "Resolve common subdomains via DNS wordlist with wildcard detection"
}
func (m *DnsWordlistModule) SupportedTargets() []core.TargetKind {
	return []core.TargetKind{core.TargetDomain, core.TargetURL}
}
func (m *DnsWordlistModule) Profiles() []string       { return []string{"recon", "dns", "full"} }
func (m *DnsWordlistModule) RequiresHostIP() bool     { return false }
func (m *DnsWordlistModule) DedupeByBaseDomain() bool { return true }

func resolvesAddress(ctx context.Context, host string) bool {
	if answers, _, err := queryDNS(ctx, host, dns.TypeA); err == nil && len(answers) > 0 {
		return true
	}
	if answers, _, err := queryDNS(ctx, host, dns.TypeAAAA); err == nil && len(answers) > 0 {
		return true
	}
	return false
}

func (m *DnsWordlistModule) Run(ctx context.Context, target core.Target) ([]core.Finding, error) {
	if target.Host == "" {
		return nil, nil
	}

	base := target.BaseDomain()

	// detect wildcard dns (*.domain) using random labels before probing
	if resolvesAddress(ctx, "caly-wc-"+randomHex(5)+"."+base) &&
		resolvesAddress(ctx, "caly-wc-"+randomHex(5)+"."+base) {
		return []core.Finding{{
			Module:   m.Name(),
			RuleID:   "WORD-INFO",
			Title:    "Wildcard DNS detected (wordlist probe skipped)",
			Severity: core.SeverityInfo,
			Target:   target.Raw,
			Detail:   fmt.Sprintf("Random subdomains under %s resolve to an IP; skipping wordlist enumeration.", base),
		}}, nil
	}

	found := make([]string, 0)
	sensitive := make([]string, 0)
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)

	for _, label := range commonSubdomainLabels {
		wg.Add(1)
		go func(lbl string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			fqdn := lbl + "." + base
			if resolvesAddress(ctx, fqdn) {
				mu.Lock()
				found = append(found, fqdn)
				if sensitiveLabels[lbl] {
					sensitive = append(sensitive, fqdn)
				}
				mu.Unlock()
			}
		}(label)
	}
	wg.Wait()

	sort.Strings(found)
	sort.Strings(sensitive)

	findings := make([]core.Finding, 0)
	if len(found) > 0 {
		findings = append(findings, core.Finding{
			Module:   m.Name(),
			RuleID:   "WORD-INFO",
			Title:    fmt.Sprintf("DNS wordlist resolved %d subdomain(s)", len(found)),
			Severity: core.SeverityInfo,
			Target:   target.Raw,
			Detail:   strings.Join(found, ", "),
			Evidence: map[string]string{"count": strconv.Itoa(len(found)), "hosts": strings.Join(found, ", ")},
		})
	}

	if len(sensitive) > 0 {
		findings = append(findings, core.Finding{
			Module:      m.Name(),
			RuleID:      "WORD-001",
			Title:       "Sensitive admin/staging subdomain(s) resolve publicly",
			Severity:    core.SeverityLow,
			Target:      target.Raw,
			Detail:      fmt.Sprintf("Public DNS resolves sensitive host(s): %s.", strings.Join(sensitive, ", ")),
			Remediation: "Verify that dev, staging, and admin surfaces require authentication or are restricted to VPN/internal networks.",
			Evidence:    map[string]string{"hosts": strings.Join(sensitive, ", ")},
		})
	}

	return findings, nil
}
