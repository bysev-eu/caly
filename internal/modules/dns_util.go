package modules

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"caly/internal/core"
)

// cross-platform resolvers; using miekg/dns directly avoids slow Windows native DNS timeouts
var (
	dnsServersOnce sync.Once
	dnsServersList []string

	dnsCacheMu sync.RWMutex
	dnsCache   = make(map[string]dnsCacheEntry)
)

type dnsCacheEntry struct {
	answers  []dns.RR
	nxdomain bool
}

func getDNSServers() []string {
	dnsServersOnce.Do(func() {
		servers := make([]string, 0, 3)
		if cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf"); err == nil && len(cfg.Servers) > 0 {
			servers = append(servers, net.JoinHostPort(cfg.Servers[0], cfg.Port))
		}
		servers = append(servers, "1.1.1.1:53", "8.8.8.8:53")
		dnsServersList = servers
	})
	return dnsServersList
}

func queryDNS(ctx context.Context, name string, qtype uint16) ([]dns.RR, bool, error) {
	fqdn := dns.Fqdn(strings.ToLower(strings.TrimSpace(name)))
	cacheKey := fmt.Sprintf("%d:%s", qtype, fqdn)

	dnsCacheMu.RLock()
	if cached, ok := dnsCache[cacheKey]; ok {
		dnsCacheMu.RUnlock()
		return cached.answers, cached.nxdomain, nil
	}
	dnsCacheMu.RUnlock()

	client := &dns.Client{Timeout: 2500 * time.Millisecond}
	msg := new(dns.Msg)
	msg.SetQuestion(fqdn, qtype)
	msg.RecursionDesired = true

	var lastErr error
	for _, srv := range getDNSServers() {
		qCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		resp, _, err := client.ExchangeContext(qCtx, msg, srv)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		if resp == nil {
			continue
		}
		if resp.Rcode == dns.RcodeSuccess {
			dnsCacheMu.Lock()
			dnsCache[cacheKey] = dnsCacheEntry{answers: resp.Answer, nxdomain: false}
			dnsCacheMu.Unlock()
			return resp.Answer, false, nil
		}
		if resp.Rcode == dns.RcodeNameError {
			dnsCacheMu.Lock()
			dnsCache[cacheKey] = dnsCacheEntry{answers: nil, nxdomain: true}
			dnsCacheMu.Unlock()
			return nil, true, nil
		}
	}
	return nil, false, lastErr
}

func lookupTXT(ctx context.Context, name string) []string {
	answers, _, err := queryDNS(ctx, name, dns.TypeTXT)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(answers))
	for _, rr := range answers {
		if txt, ok := rr.(*dns.TXT); ok {
			out = append(out, strings.Join(txt.Txt, ""))
		}
	}
	return out
}

func hasMXRecord(ctx context.Context, host string) bool {
	answers, _, err := queryDNS(ctx, host, dns.TypeMX)
	if err != nil {
		return false
	}
	for _, rr := range answers {
		if _, ok := rr.(*dns.MX); ok {
			return true
		}
	}
	return false
}

func lookupCNAME(ctx context.Context, name string) string {
	answers, _, err := queryDNS(ctx, name, dns.TypeCNAME)
	if err != nil {
		return ""
	}
	for _, rr := range answers {
		if c, ok := rr.(*dns.CNAME); ok {
			return strings.ToLower(strings.TrimSuffix(c.Target, "."))
		}
	}
	return ""
}

func isNXDOMAIN(ctx context.Context, host string) bool {
	answers, nx, err := queryDNS(ctx, host, dns.TypeA)
	if err != nil {
		return false
	}
	if len(answers) > 0 {
		return false
	}
	return nx
}

func hasCAAWithInheritance(ctx context.Context, host string) (bool, string) {
	// walk up from subdomain to apex per rfc 8659 (stopping at apex)
	cleaned := strings.ToLower(strings.TrimSuffix(host, "."))
	base := core.BaseDomain(cleaned)
	labels := strings.Split(cleaned, ".")
	baseLabels := len(strings.Split(base, "."))
	if len(labels) < baseLabels {
		return false, ""
	}
	for i := 0; i <= len(labels)-baseLabels; i++ {
		candidate := strings.Join(labels[i:], ".")
		answers, _, _ := queryDNS(ctx, candidate, dns.TypeCAA)
		for _, rr := range answers {
			if _, ok := rr.(*dns.CAA); ok {
				return true, candidate
			}
		}
	}
	return false, ""
}

func hasDNSKEY(ctx context.Context, host string) bool {
	answers, _, _ := queryDNS(ctx, host, dns.TypeDNSKEY)
	for _, rr := range answers {
		if _, ok := rr.(*dns.DNSKEY); ok {
			return true
		}
	}
	return false
}
