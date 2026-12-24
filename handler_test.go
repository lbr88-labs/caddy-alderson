package alderson

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

type mockAlderson struct {
	mu sync.Mutex

	batchCalls   int
	scoreCalls   int
	authzCalls   int
	lastBatch    []ScoreEvent
	lastAuthz    ExtAuthzRequest
	authzHeaders http.Header
	authzBody    []byte
	rawBodies    []string

	denyContains string
	delay        time.Duration
	status       int
	blockBatch   chan struct{}
}

func (m *mockAlderson) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if m.delay > 0 {
		time.Sleep(m.delay)
	}
	if m.blockBatch != nil && r.URL.Path == scoreBatchPath {
		select {
		case <-m.blockBatch:
		case <-r.Context().Done():
			return
		}
	}

	switch r.URL.Path {
	case scoreBatchPath:
		var req batchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.batchCalls++
		m.lastBatch = append([]ScoreEvent(nil), req.Events...)
		for _, ev := range req.Events {
			m.rawBodies = append(m.rawBodies, ev.Raw)
		}
		m.mu.Unlock()
		if m.status != 0 && m.status != http.StatusOK {
			http.Error(w, "batch failed", m.status)
			return
		}
		decs := make([]Decision, len(req.Events))
		for i, ev := range req.Events {
			decs[i] = Decision{Tier: "allow", EntityID: ev.EntityID, TargetID: ev.TargetID}
			if m.denyContains != "" && strings.Contains(ev.Raw, m.denyContains) {
				decs[i].Tier = "auto_block"
				decs[i].SyntaxHit = true
			}
		}
		_ = json.NewEncoder(w).Encode(batchResponse{Decisions: decs})
	case scorePath:
		var ev ScoreEvent
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.scoreCalls++
		m.rawBodies = append(m.rawBodies, ev.Raw)
		m.mu.Unlock()
		dec := Decision{Tier: "allow", EntityID: ev.EntityID}
		if m.denyContains != "" && strings.Contains(ev.Raw, m.denyContains) {
			dec.Tier = "auto_block"
		}
		_ = json.NewEncoder(w).Encode(dec)
	case extAuthzPath:
		body, _ := io.ReadAll(r.Body)
		m.mu.Lock()
		m.authzCalls++
		m.authzHeaders = r.Header.Clone()
		m.authzBody = append([]byte(nil), body...)
		m.lastAuthz = ExtAuthzRequest{
			Method:   r.Header.Get("X-Original-Method"),
			URI:      r.Header.Get("X-Original-Uri"),
			ClientIP: r.Header.Get("X-Forwarded-For"),
			TenantID: r.Header.Get("X-Tenant-Id"),
			Body:     body,
		}
		deny := m.denyContains
		m.mu.Unlock()
		dec := Decision{Tier: "allow", EntityID: r.Header.Get("X-Forwarded-For"), EventScore: 0.1, EntityScore: 0.2}
		status := http.StatusOK
		uri := r.Header.Get("X-Original-Uri")
		if deny != "" && (strings.Contains(uri, deny) || strings.Contains(string(body), deny)) {
			dec.Tier = "auto_block"
			dec.SyntaxHit = true
			dec.SyntaxEvidence = "test"
			status = http.StatusForbidden
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(dec)
	default:
		http.NotFound(w, r)
	}
}

type mockSnapshot struct {
	batchCalls   int
	scoreCalls   int
	authzCalls   int
	lastBatch    []ScoreEvent
	lastAuthz    ExtAuthzRequest
	authzHeaders http.Header
	authzBody    []byte
	rawBodies    []string
}

func (m *mockAlderson) snapshot() mockSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return mockSnapshot{
		batchCalls:   m.batchCalls,
		scoreCalls:   m.scoreCalls,
		authzCalls:   m.authzCalls,
		lastBatch:    append([]ScoreEvent(nil), m.lastBatch...),
		lastAuthz:    m.lastAuthz,
		authzHeaders: m.authzHeaders.Clone(),
		authzBody:    append([]byte(nil), m.authzBody...),
		rawBodies:    append([]string(nil), m.rawBodies...),
	}
}

func provisionHandler(t *testing.T, h *Handler) {
	t.Helper()
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	if err := h.Provision(ctx); err != nil {
		t.Fatalf("provision: %v", err)
	}
	t.Cleanup(func() {
		_ = h.Cleanup()
	})
}

func serve(h Handler, req *http.Request) (*httptest.ResponseRecorder, error) {
	rec := httptest.NewRecorder()
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return nil
	})
	err := h.ServeHTTP(rec, req, next)
	return rec, err
}

func handlerErrorStatus(err error) int {
	var herr caddyhttp.HandlerError
	if errors.As(err, &herr) {
		return herr.StatusCode
	}
	return 0
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met before timeout")
}

func TestShadowFlushOnBatchSize(t *testing.T) {
	mock := &mockAlderson{}
	srv := httptest.NewServer(mock)
	t.Cleanup(srv.Close)

	h := &Handler{
		Endpoint:      srv.URL,
		Mode:          modeShadow,
		BatchSize:     2,
		FlushInterval: caddy.Duration(time.Hour),
		QueueSize:     16,
	}
	provisionHandler(t, h)

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/api/v1/catalog", nil)
		rec, err := serve(*h, req)
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
	}

	waitFor(t, 2*time.Second, func() bool {
		return mock.snapshot().batchCalls >= 1
	})
	got := mock.snapshot()
	if len(got.lastBatch) != 2 {
		t.Fatalf("batch size = %d, want 2", len(got.lastBatch))
	}
	if h.Stats().Flushed < 2 {
		t.Fatalf("flushed = %d", h.Stats().Flushed)
	}
}

func TestShadowFlushOnInterval(t *testing.T) {
	mock := &mockAlderson{}
	srv := httptest.NewServer(mock)
	t.Cleanup(srv.Close)

	h := &Handler{
		Endpoint:      srv.URL,
		Mode:          modeShadow,
		BatchSize:     50,
		FlushInterval: caddy.Duration(40 * time.Millisecond),
		QueueSize:     64,
	}
	provisionHandler(t, h)

	req := httptest.NewRequest(http.MethodGet, "http://example.com/pricing", nil)
	if _, err := serve(*h, req); err != nil {
		t.Fatalf("serve: %v", err)
	}

	waitFor(t, 2*time.Second, func() bool {
		return mock.snapshot().batchCalls >= 1
	})
	if got := mock.snapshot(); len(got.lastBatch) != 1 {
		t.Fatalf("interval flush batch = %d, want 1", len(got.lastBatch))
	}
}

func TestShadowDrainOnCleanup(t *testing.T) {
	mock := &mockAlderson{}
	srv := httptest.NewServer(mock)
	t.Cleanup(srv.Close)

	h := &Handler{
		Endpoint:      srv.URL,
		Mode:          modeShadow,
		BatchSize:     50,
		FlushInterval: caddy.Duration(time.Hour),
		QueueSize:     64,
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := h.Provision(ctx); err != nil {
		t.Fatalf("provision: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/drain", nil)
	if _, err := serve(*h, req); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if err := h.Cleanup(); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if mock.snapshot().batchCalls < 1 {
		t.Fatal("cleanup did not drain the queued event")
	}
}

func TestShadowDoesNotBlockAndDropsWhenQueueFull(t *testing.T) {
	release := make(chan struct{})
	mock := &mockAlderson{blockBatch: release}
	srv := httptest.NewServer(mock)
	t.Cleanup(srv.Close)

	h := &Handler{
		Endpoint:      srv.URL,
		Mode:          modeShadow,
		BatchSize:     1,
		FlushInterval: caddy.Duration(time.Hour),
		QueueSize:     1,
		Workers:       1,
	}
	provisionHandler(t, h)
	// Unblock the mock before handler cleanup drains the worker.
	t.Cleanup(func() { close(release) })

	// First request occupies the worker once the batch of 1 is taken.
	req := httptest.NewRequest(http.MethodGet, "http://example.com/one", nil)
	start := time.Now()
	if _, err := serve(*h, req); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("shadow request blocked for %s", time.Since(start))
	}

	waitFor(t, time.Second, func() bool {
		return h.Stats().Enqueued >= 1
	})

	var droppedBefore uint64
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/more", nil)
		start = time.Now()
		rec, err := serve(*h, req)
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		if time.Since(start) > 200*time.Millisecond {
			t.Fatalf("full-queue request blocked for %s", time.Since(start))
		}
		if h.Stats().DroppedQueueFull > droppedBefore {
			return
		}
	}
	t.Fatalf("expected queue-full drops, stats=%+v", h.Stats())
}

func TestShadowUnreachableBackendDoesNotFailRequests(t *testing.T) {
	h := &Handler{
		Endpoint:      "http://127.0.0.1:1",
		Mode:          modeShadow,
		BatchSize:     1,
		FlushInterval: caddy.Duration(20 * time.Millisecond),
		QueueSize:     8,
	}
	provisionHandler(t, h)

	req := httptest.NewRequest(http.MethodGet, "http://example.com/ok", nil)
	start := time.Now()
	rec, err := serve(*h, req)
	if err != nil {
		t.Fatalf("serve: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("unreachable backend slowed request: %s", time.Since(start))
	}

	waitFor(t, 3*time.Second, func() bool {
		return h.Stats().DroppedBackend >= 1
	})
}

func TestShadowSkipPathsAndRedaction(t *testing.T) {
	mock := &mockAlderson{}
	srv := httptest.NewServer(mock)
	t.Cleanup(srv.Close)

	h := &Handler{
		Endpoint:      srv.URL,
		Mode:          modeShadow,
		BatchSize:     1,
		FlushInterval: caddy.Duration(time.Hour),
		QueueSize:     8,
		SkipPaths:     []string{"/healthz"},
	}
	provisionHandler(t, h)

	skipReq := httptest.NewRequest(http.MethodGet, "http://example.com/healthz", nil)
	if _, err := serve(*h, skipReq); err != nil {
		t.Fatalf("skip serve: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if mock.snapshot().batchCalls != 0 {
		t.Fatal("skip path was scored")
	}
	if h.Stats().Skipped != 1 {
		t.Fatalf("skipped = %d", h.Stats().Skipped)
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/search?q=1&api_key=super-secret", nil)
	req.Header.Set("Authorization", "Bearer leaked-secret")
	req.Header.Set("Cookie", "sid=leaked-cookie")
	req.Header.Set("User-Agent", "redact-test")
	if _, err := serve(*h, req); err != nil {
		t.Fatalf("serve: %v", err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return len(mock.snapshot().rawBodies) >= 1
	})
	raw := mock.snapshot().rawBodies[0]
	for _, secret := range []string{"leaked-secret", "leaked-cookie", "super-secret"} {
		if strings.Contains(raw, secret) {
			t.Errorf("shadow telemetry leaked %q: %s", secret, raw)
		}
	}
	if !strings.Contains(raw, "User-Agent: redact-test") {
		t.Errorf("missing user-agent: %s", raw)
	}
}

func TestEnforceAllowAndDeny(t *testing.T) {
	mock := &mockAlderson{denyContains: "UNION"}
	srv := httptest.NewServer(mock)
	t.Cleanup(srv.Close)

	h := &Handler{
		Endpoint: srv.URL,
		Mode:     modeEnforce,
		Timeout:  caddy.Duration(time.Second),
		TenantID: "acme",
	}
	provisionHandler(t, h)

	allowReq := httptest.NewRequest(http.MethodGet, "http://example.com/api/v1/catalog?page=2", nil)
	allowReq.RemoteAddr = "203.0.113.10:1234"
	rec, err := serve(*h, allowReq)
	if err != nil {
		t.Fatalf("allow serve: %v", err)
	}
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("allow response = %d %q", rec.Code, rec.Body.String())
	}

	denyReq := httptest.NewRequest(http.MethodGet, "http://example.com/search?q=1'+UNION+SELECT+*+FROM+users--", nil)
	denyReq.RemoteAddr = "203.0.113.99:1234"
	_, err = serve(*h, denyReq)
	if handlerErrorStatus(err) != http.StatusForbidden {
		t.Fatalf("deny error = %v, status %d", err, handlerErrorStatus(err))
	}

	got := mock.snapshot()
	if got.authzCalls != 2 {
		t.Fatalf("authz calls = %d", got.authzCalls)
	}
	if got.lastAuthz.Method != http.MethodGet {
		t.Errorf("method = %q", got.lastAuthz.Method)
	}
	if got.lastAuthz.TenantID != "acme" {
		t.Errorf("tenant = %q", got.lastAuthz.TenantID)
	}
	if got.lastAuthz.ClientIP != "203.0.113.99" {
		t.Errorf("client ip = %q", got.lastAuthz.ClientIP)
	}
	if h.Stats().EnforceAllowed != 1 || h.Stats().EnforceDenied != 1 {
		t.Fatalf("stats = %+v", h.Stats())
	}
}

func TestEnforceTimeoutFailOpenAndClosed(t *testing.T) {
	mock := &mockAlderson{delay: 200 * time.Millisecond}
	srv := httptest.NewServer(mock)
	t.Cleanup(srv.Close)

	open := true
	hOpen := &Handler{
		Endpoint: srv.URL,
		Mode:     modeEnforce,
		Timeout:  caddy.Duration(30 * time.Millisecond),
		FailOpen: &open,
	}
	provisionHandler(t, hOpen)
	req := httptest.NewRequest(http.MethodGet, "http://example.com/slow", nil)
	rec, err := serve(*hOpen, req)
	if err != nil {
		t.Fatalf("fail_open serve: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("fail_open status = %d", rec.Code)
	}
	if hOpen.Stats().EnforceFailOpen != 1 {
		t.Fatalf("fail_open stats = %+v", hOpen.Stats())
	}

	closed := false
	hClosed := &Handler{
		Endpoint: srv.URL,
		Mode:     modeEnforce,
		Timeout:  caddy.Duration(30 * time.Millisecond),
		FailOpen: &closed,
	}
	provisionHandler(t, hClosed)
	_, err = serve(*hClosed, httptest.NewRequest(http.MethodGet, "http://example.com/slow", nil))
	if handlerErrorStatus(err) != http.StatusServiceUnavailable {
		t.Fatalf("fail_closed error = %v, status %d", err, handlerErrorStatus(err))
	}
	if hClosed.Stats().EnforceFailClosed != 1 {
		t.Fatalf("fail_closed stats = %+v", hClosed.Stats())
	}
}

func TestEnforceSkipPaths(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"tier":"auto_block"}`))
	}))
	t.Cleanup(srv.Close)

	h := &Handler{
		Endpoint:  srv.URL,
		Mode:      modeEnforce,
		Timeout:   caddy.Duration(time.Second),
		SkipPaths: []string{"/healthz"},
	}
	provisionHandler(t, h)

	rec, err := serve(*h, httptest.NewRequest(http.MethodGet, "http://example.com/healthz", nil))
	if err != nil {
		t.Fatalf("serve: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if calls.Load() != 0 {
		t.Fatal("skip path contacted aldersond")
	}
}

func TestEnforceSendsAPIKeyAndRedactedURI(t *testing.T) {
	mock := &mockAlderson{}
	srv := httptest.NewServer(mock)
	t.Cleanup(srv.Close)

	h := &Handler{
		Endpoint: srv.URL,
		Mode:     modeEnforce,
		Timeout:  caddy.Duration(time.Second),
		APIKey:   "plugin-key",
	}
	provisionHandler(t, h)

	req := httptest.NewRequest(http.MethodPost, "http://example.com/login?token=super-secret", strings.NewReader("password=hunter2"))
	req.Header.Set("Authorization", "Bearer client-secret")
	if _, err := serve(*h, req); err != nil {
		t.Fatalf("serve: %v", err)
	}
	got := mock.snapshot()
	if got.authzHeaders.Get("Authorization") != "Bearer plugin-key" {
		t.Errorf("authorization = %q", got.authzHeaders.Get("Authorization"))
	}
	if strings.Contains(got.lastAuthz.URI, "super-secret") {
		t.Errorf("uri leaked token: %q", got.lastAuthz.URI)
	}
}

func TestProvisionRejectsInvalidMode(t *testing.T) {
	h := &Handler{Mode: "detect"}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := h.Provision(ctx); err == nil {
		_ = h.Cleanup()
		t.Fatal("expected provision error")
	}
}
