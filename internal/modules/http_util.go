package modules

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"time"

	"caly/internal/core"
)

// newAuditHTTPClient builds an HTTP client that tolerates expired/self-signed certs
// unless --strict-http-tls is set (tls_check always validates certs strictly).
func newAuditHTTPClient(ctx context.Context, timeout time.Duration, followRedirects bool) *http.Client {
	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: 5 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: !core.StrictHTTPTLS(ctx),
		},
	}

	jar, _ := cookiejar.New(nil) // never fails without options
	client := &http.Client{
		Jar:       jar,
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: checkRedirect,
	}
	if !followRedirects {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return client
}

// doAuditRequest sends an HTTP request and falls back to http:// for bare domain targets
// when port 443 returns plain HTTP instead of TLS.
func doAuditRequest(
	ctx context.Context,
	client *http.Client,
	method string,
	target core.Target,
	rawURL string,
	headers map[string]string,
) (*http.Response, error) {
	makeReq := func(u string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, method, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "caly/"+core.Version)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		return req, nil
	}

	req, err := makeReq(rawURL)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil &&
		target.Kind == core.TargetDomain &&
		strings.HasPrefix(rawURL, "https://") &&
		strings.Contains(err.Error(), "HTTP response to HTTPS client") {
		// retry over plain http so headers/paths/forms can still be inspected
		fallbackURL := "http://" + strings.TrimPrefix(rawURL, "https://")
		if fbReq, fbErr := makeReq(fallbackURL); fbErr == nil {
			return client.Do(fbReq)
		}
	}
	return resp, err
}
