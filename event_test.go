package alderson

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHeaderAndQueryRedaction(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/search?q=widgets&api_key=super-secret&token=abc", nil)
	req.Header.Set("User-Agent", "caddy-alderson-test")
	req.Header.Set("Authorization", "Bearer leaked-secret")
	req.Header.Set("Cookie", "session=leaked-cookie")
	req.Header.Set("X-Api-Key", "leaked-key")
	req.RemoteAddr = "203.0.113.10:4321"

	captured := captureRequest(req, false, defaultMaxBodyBytes)
	raw := captured.rawLog()

	for _, secret := range []string{"leaked-secret", "leaked-cookie", "leaked-key", "super-secret", "token=abc"} {
		if strings.Contains(raw, secret) {
			t.Errorf("raw telemetry leaked %q:\n%s", secret, raw)
		}
	}
	if !strings.Contains(raw, "User-Agent: caddy-alderson-test") {
		t.Errorf("expected user-agent in raw telemetry:\n%s", raw)
	}
	if !strings.Contains(raw, "GET /search?") {
		t.Errorf("expected request line in raw telemetry:\n%s", raw)
	}
	if !strings.Contains(captured.query, "REDACTED") {
		t.Errorf("expected redacted query, got %q", captured.query)
	}
	if captured.clientIP != "203.0.113.10" {
		t.Errorf("client IP = %q", captured.clientIP)
	}
}

func TestSkipPath(t *testing.T) {
	prefixes := []string{"/healthz", "/metrics", "/static/"}
	cases := map[string]bool{
		"/healthz":        true,
		"/healthz/ready":  true,
		"/metrics":        true,
		"/static/app.js":  true,
		"/static":         false,
		"/healthz-extra":  false,
		"/api/v1/catalog": false,
	}
	for path, want := range cases {
		if got := skipPath(path, prefixes); got != want {
			t.Errorf("skipPath(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestPeekBodyRestoresRequestBody(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://example.com/login", strings.NewReader("username=alice&password=hunter2"))
	got := peekBody(req, 8)
	if string(got) != "username" {
		t.Fatalf("peek = %q", got)
	}
	rest, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "username=alice&password=hunter2" {
		t.Fatalf("restored body = %q", rest)
	}
}
