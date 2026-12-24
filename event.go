package alderson

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

const (
	defaultMaxBodyBytes = 1024
	redactedValue       = "REDACTED"
)

// Headers that must never be forwarded to aldersond in the raw event text.
var sensitiveHeaders = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
	"x-api-key":           {},
	"api-key":             {},
	"x-auth-token":        {},
	"x-access-token":      {},
	"x-csrf-token":        {},
	"x-xsrf-token":        {},
}

// Safe request headers copied into shadow-mode telemetry by default.
var safeHeaders = []string{
	"Host",
	"User-Agent",
	"Accept",
	"Accept-Language",
	"Content-Type",
	"Content-Length",
	"Referer",
	"Origin",
	"X-Requested-With",
	"X-Forwarded-For",
	"X-Real-IP",
}

var sensitiveQueryKeys = map[string]struct{}{
	"access_token":  {},
	"api_key":       {},
	"apikey":        {},
	"auth":          {},
	"authorization": {},
	"key":           {},
	"password":      {},
	"passwd":        {},
	"secret":        {},
	"session":       {},
	"token":         {},
}

type capturedRequest struct {
	method   string
	host     string
	path     string
	query    string
	uri      string
	clientIP string
	headers  http.Header
	body     []byte
	ts       time.Time
}

func captureRequest(r *http.Request, includeBody bool, maxBody int) capturedRequest {
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	query := redactQuery(r.URL.RawQuery)
	uri := path
	if query != "" {
		uri += "?" + query
	}

	cap := capturedRequest{
		method:   r.Method,
		host:     r.Host,
		path:     path,
		query:    query,
		uri:      uri,
		clientIP: clientIP(r),
		headers:  selectHeaders(r),
		ts:       time.Now(),
	}
	if includeBody {
		cap.body = peekBody(r, maxBody)
	}
	return cap
}

func (c capturedRequest) rawLog() string {
	var b strings.Builder
	b.Grow(256)
	b.WriteString(c.method)
	b.WriteByte(' ')
	b.WriteString(c.uri)
	b.WriteString(" HTTP/1.1\n")
	if c.host != "" {
		b.WriteString("Host: ")
		b.WriteString(c.host)
		b.WriteByte('\n')
	}
	for _, name := range safeHeaders {
		if strings.EqualFold(name, "Host") {
			continue
		}
		vals := c.headers.Values(name)
		for _, v := range vals {
			b.WriteString(name)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	if len(c.body) > 0 {
		b.WriteByte('\n')
		b.Write(c.body)
	}
	return b.String()
}

func (c capturedRequest) scoreEvent(tenantID string, status *int) ScoreEvent {
	ev := ScoreEvent{
		Raw:              c.rawLog(),
		EntityID:         c.clientIP,
		TenantID:         tenantID,
		Surface:          "http_waf",
		TargetID:         "route:" + c.path,
		TS:               float64(c.ts.UnixNano()) / 1e9,
		HTTPStatus:       status,
		EntityRole:       "external_ip",
		AssetCriticality: 0.7,
	}
	if ev.EntityID == "" {
		ev.EntityID = "anon"
	}
	return ev
}

func selectHeaders(r *http.Request) http.Header {
	out := make(http.Header, len(safeHeaders))
	for _, name := range safeHeaders {
		if _, sensitive := sensitiveHeaders[strings.ToLower(name)]; sensitive {
			continue
		}
		if strings.EqualFold(name, "Host") {
			if r.Host != "" {
				out.Set("Host", r.Host)
			}
			continue
		}
		if vals := r.Header.Values(name); len(vals) > 0 {
			out[http.CanonicalHeaderKey(name)] = append([]string(nil), vals...)
		}
	}
	return out
}

func redactQuery(raw string) string {
	if raw == "" {
		return ""
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return raw
	}
	changed := false
	for key := range values {
		if _, sensitive := sensitiveQueryKeys[strings.ToLower(key)]; sensitive {
			values[key] = []string{redactedValue}
			changed = true
		}
	}
	if !changed {
		return raw
	}
	return values.Encode()
}

func clientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if ip, ok := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string); ok && ip != "" {
		return ip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func peekBody(r *http.Request, max int) []byte {
	if r == nil || r.Body == nil || r.Body == http.NoBody || max <= 0 {
		return nil
	}
	buf, err := io.ReadAll(io.LimitReader(r.Body, int64(max)))
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(buf), r.Body))
	if err != nil || len(buf) == 0 {
		return buf
	}
	if !utf8.Valid(buf) {
		return []byte(strings.ToValidUTF8(string(buf), "\uFFFD"))
	}
	return buf
}

func skipPath(path string, prefixes []string) bool {
	if path == "" {
		path = "/"
	}
	for _, prefix := range prefixes {
		if prefix == "" {
			continue
		}
		if path == prefix {
			return true
		}
		if strings.HasSuffix(prefix, "/") {
			if strings.HasPrefix(path, prefix) {
				return true
			}
			continue
		}
		if strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}
