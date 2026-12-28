package modules

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"caly/internal/core"
)

type TlsCheckModule struct{}

func (m *TlsCheckModule) Name() string        { return "tls_check" }
func (m *TlsCheckModule) Description() string { return "Inspect TLS protocol version, legacy probes, and certificate expiry" }
func (m *TlsCheckModule) SupportedTargets() []core.TargetKind {
	return []core.TargetKind{core.TargetDomain, core.TargetURL}
}
func (m *TlsCheckModule) Profiles() []string       { return []string{"quick", "passive", "web", "infra", "full"} }
func (m *TlsCheckModule) RequiresHostIP() bool     { return true }
func (m *TlsCheckModule) DedupeByBaseDomain() bool { return false }

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	default:
		return "unknown"
	}
}

func supportsLegacyTLS(ctx context.Context, addr, host string, version uint16) bool {
	// probe whether server accepts a deprecated tls version
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 3 * time.Second},
		Config: &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true,
			MinVersion:         version,
			MaxVersion:         version,
		},
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (m *TlsCheckModule) Run(ctx context.Context, target core.Target) ([]core.Finding, error) {
	if target.Host == "" {
		return nil, nil
	}

	port := target.Port
	if port == 0 {
		port = 443
	}
	addr := net.JoinHostPort(target.Host, strconv.Itoa(port))
	findings := make([]core.Finding, 0)

	// open tls connection with default system ca verification
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 8 * time.Second},
		Config: &tls.Config{
			ServerName: target.Host,
		},
	}

	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		errLower := strings.ToLower(err.Error())
		if strings.Contains(errLower, "x509:") || strings.Contains(errLower, "certificate") {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "TLS-001",
				Title:       "TLS certificate verification failed",
				Severity:    core.SeverityHigh,
				Target:      target.Raw,
				Detail:      err.Error(),
				Remediation: "Install a valid certificate issued by a trusted CA matching the hostname.",
			})
			return findings, nil
		}
		return nil, err
	}
	defer rawConn.Close()

	tlsConn := rawConn.(*tls.Conn)
	state := tlsConn.ConnectionState()
	verName := tlsVersionName(state.Version)
	cipherName := tls.CipherSuiteName(state.CipherSuite)

	// flag outdated negotiated tls versions
	if state.Version == tls.VersionTLS10 || state.Version == tls.VersionTLS11 {
		findings = append(findings, core.Finding{
			Module:      m.Name(),
			RuleID:      "TLS-002",
			Title:       fmt.Sprintf("Deprecated TLS version negotiated (%s)", verName),
			Severity:    core.SeverityHigh,
			Target:      target.Raw,
			Detail:      fmt.Sprintf("Server negotiated %s, which is deprecated.", verName),
			Remediation: "Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.",
			Evidence:    map[string]string{"protocol": verName},
		})
	}

	// actively probe legacy tls 1.0 and 1.1 acceptance
	for _, legacy := range []struct {
		label string
		ver   uint16
	}{
		{"TLSv1.0", tls.VersionTLS10},
		{"TLSv1.1", tls.VersionTLS11},
	} {
		if supportsLegacyTLS(ctx, addr, target.Host, legacy.ver) {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "TLS-002B",
				Title:       fmt.Sprintf("Server still accepts %s", legacy.label),
				Severity:    core.SeverityHigh,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("%s completed a handshake using deprecated %s.", addr, legacy.label),
				Remediation: "Disable TLS 1.0 and TLS 1.1 on your TLS terminator or reverse proxy.",
				Evidence:    map[string]string{"accepted_legacy_protocol": legacy.label},
			})
		}
	}

	// check leaf certificate expiration window
	sansCount := 0
	sansSample := ""
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		sansCount = len(cert.DNSNames)
		if len(cert.DNSNames) > 6 {
			sansSample = strings.Join(cert.DNSNames[:6], ", ")
		} else {
			sansSample = strings.Join(cert.DNSNames, ", ")
		}

		daysLeft := int(time.Until(cert.NotAfter).Hours() / 24)
		if daysLeft < 0 {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "TLS-003",
				Title:       "TLS certificate is expired",
				Severity:    core.SeverityCritical,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("Certificate expired %d day(s) ago.", -daysLeft),
				Remediation: "Renew and deploy the TLS certificate immediately.",
				Evidence:    map[string]string{"not_after": cert.NotAfter.Format(time.RFC3339)},
			})
		} else if daysLeft <= 14 {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "TLS-004",
				Title:       "TLS certificate expires soon",
				Severity:    core.SeverityHigh,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("Certificate expires in %d day(s) (%s).", daysLeft, cert.NotAfter.Format("2006-01-02")),
				Remediation: "Renew the certificate and verify automated ACME renewal.",
				Evidence:    map[string]string{"not_after": cert.NotAfter.Format(time.RFC3339)},
			})
		} else if daysLeft <= 30 {
			findings = append(findings, core.Finding{
				Module:      m.Name(),
				RuleID:      "TLS-005",
				Title:       "TLS certificate expires within 30 days",
				Severity:    core.SeverityMedium,
				Target:      target.Raw,
				Detail:      fmt.Sprintf("Certificate expires in %d day(s) (%s).", daysLeft, cert.NotAfter.Format("2006-01-02")),
				Remediation: "Check your certificate renewal schedule.",
				Evidence:    map[string]string{"not_after": cert.NotAfter.Format(time.RFC3339)},
			})
		}
	}

	// record handshake summary
	findings = append(findings, core.Finding{
		Module:   m.Name(),
		RuleID:   "TLS-INFO",
		Title:    "TLS handshake summary",
		Severity: core.SeverityInfo,
		Target:   target.Raw,
		Detail:   fmt.Sprintf("Negotiated %s on %s (%d SANs).", verName, addr, sansCount),
		Evidence: map[string]string{
			"protocol": verName,
			"cipher":   cipherName,
			"sans":     sansSample,
		},
	})

	return findings, nil
}
