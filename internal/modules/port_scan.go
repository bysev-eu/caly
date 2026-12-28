package modules

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"caly/internal/core"
)

type portSpec struct {
	port     int
	service  string
	severity core.Severity
}

var commonPorts = []portSpec{
	{21, "FTP", core.SeverityMedium},
	{22, "SSH", core.SeverityInfo},
	{23, "Telnet", core.SeverityHigh},
	{25, "SMTP", core.SeverityInfo},
	{80, "HTTP", core.SeverityInfo},
	{443, "HTTPS", core.SeverityInfo},
	{3000, "Dev HTTP (3000)", core.SeverityLow},
	{3306, "MySQL", core.SeverityHigh},
	{5432, "PostgreSQL", core.SeverityHigh},
	{6379, "Redis", core.SeverityCritical},
	{8000, "Alt HTTP (8000)", core.SeverityLow},
	{8080, "Alt HTTP (8080)", core.SeverityLow},
	{8443, "Alt HTTPS (8443)", core.SeverityInfo},
	{9200, "Elasticsearch", core.SeverityCritical},
	{27017, "MongoDB", core.SeverityCritical},
}

type openPortResult struct {
	spec   portSpec
	banner string
}

type PortScanModule struct{}

func (m *PortScanModule) Name() string        { return "port_scan" }
func (m *PortScanModule) Description() string { return "Concurrent TCP check on common web, admin, and database ports" }
func (m *PortScanModule) SupportedTargets() []core.TargetKind {
	return []core.TargetKind{core.TargetDomain, core.TargetURL}
}
func (m *PortScanModule) Profiles() []string       { return []string{"infra", "recon", "full"} }
func (m *PortScanModule) RequiresHostIP() bool     { return true }
func (m *PortScanModule) DedupeByBaseDomain() bool { return false }

func probePort(ctx context.Context, host string, port int) (bool, string) {
	// tcp connect check with light banner grab
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false, ""
	}
	defer conn.Close()

	banner := ""
	if port == 21 || port == 22 || port == 25 {
		_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
		buf := make([]byte, 128)
		if n, err := conn.Read(buf); err == nil && n > 0 {
			banner = strings.TrimSpace(string(buf[:n]))
		}
	}
	return true, banner
}

func (m *PortScanModule) Run(ctx context.Context, target core.Target) ([]core.Finding, error) {
	if target.Host == "" {
		return nil, nil
	}

	openPorts := make([]openPortResult, 0)
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)

	for _, ps := range commonPorts {
		wg.Add(1)
		go func(spec portSpec) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			if ok, banner := probePort(ctx, target.Host, spec.port); ok {
				mu.Lock()
				openPorts = append(openPorts, openPortResult{spec: spec, banner: banner})
				mu.Unlock()
			}
		}(ps)
	}
	wg.Wait()

	sort.Slice(openPorts, func(i, j int) bool {
		return openPorts[i].spec.port < openPorts[j].spec.port
	})

	findings := make([]core.Finding, 0)
	portLabels := make([]string, 0, len(openPorts))

	for _, res := range openPorts {
		portLabels = append(portLabels, fmt.Sprintf("%d/%s", res.spec.port, res.spec.service))
		if res.spec.severity != core.SeverityInfo {
			detail := fmt.Sprintf("TCP port %d (%s) is reachable on %s.", res.spec.port, res.spec.service, target.Host)
			if res.banner != "" {
				detail += " Banner: " + res.banner
			}
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      fmt.Sprintf("PORT-%d", res.spec.port),
				Title:       fmt.Sprintf("Exposed service: %s (port %d)", res.spec.service, res.spec.port),
				Severity:    res.spec.severity,
				Target:      target.Raw,
				Detail:      detail,
				Remediation: "Restrict this port via firewall/security groups to internal or VPN IPs only.",
				Evidence:    map[string]string{"port": strconv.Itoa(res.spec.port), "service": res.spec.service, "banner": res.banner},
			})
		}
	}

	if len(openPorts) > 0 {
		listStr := strings.Join(portLabels, ", ")
		findings = append(findings, core.Finding{
			Module:   m.Name(),
			RuleID:   "PORT-INFO",
			Title:    fmt.Sprintf("Open TCP ports detected (%d)", len(openPorts)),
			Severity: core.SeverityInfo,
			Target:   target.Raw,
			Detail:   fmt.Sprintf("Reachable on %s: %s.", target.Host, listStr),
			Evidence: map[string]string{"open_ports": listStr},
		})
	}

	return findings, nil
}
