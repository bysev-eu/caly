package modules

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"caly/internal/core"
)

func TestRedirectStaysOnTarget(t *testing.T) {
	hits := 0
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer other.Close()
	// same machine, different host name: counts as a third party
	away := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/away" {
			http.Redirect(w, r, away, http.StatusFound)
			return
		}
		if _, err := r.Cookie("ok"); err != nil {
			http.SetCookie(w, &http.Cookie{Name: "ok", Value: "1", Path: "/"})
			http.Redirect(w, r, r.URL.Path, http.StatusTemporaryRedirect)
		}
	}))
	defer srv.Close()

	client := newAuditHTTPClient(context.Background(), 2*time.Second, true)
	var off *core.OffTargetError
	if _, err := client.Get(srv.URL + "/away"); !errors.As(err, &off) {
		t.Fatalf("expected off-target error, got %v", err)
	}
	if hits != 0 {
		t.Fatalf("third party received %d request(s)", hits)
	}
	resp, err := client.Get(srv.URL + "/cookie")
	if err != nil {
		t.Fatalf("cookie redirect should succeed: %v", err)
	}
	resp.Body.Close()
}

func TestSameSite(t *testing.T) {
	if !sameSite("example.com", "www.example.com") || sameSite("a.example.com", "guns.lol") {
		t.Fatal("unexpected sameSite result")
	}
}
