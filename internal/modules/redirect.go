package modules

import (
	"errors"
	"net/http"
	"strings"

	"caly/internal/core"
)

// sameSite accepts the same host, or the apex/www pair of that host.
func sameSite(a, b string) bool {
	norm := func(h string) string {
		return strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(h), "."), "www.")
	}
	return norm(a) == norm(b)
}

// checkRedirect stops requests from reaching hosts the user did not ask to audit.
func checkRedirect(req *http.Request, via []*http.Request) error {
	from, to := via[0].URL.Hostname(), req.URL.Hostname()
	if !sameSite(from, to) {
		return &core.OffTargetError{Host: to}
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}
