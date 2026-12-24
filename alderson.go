package alderson

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

const (
	modeShadow  = "shadow"
	modeEnforce = "enforce"

	defaultEndpoint      = "http://127.0.0.1:8080"
	defaultTimeout       = 100 * time.Millisecond
	defaultBatchSize     = 32
	defaultFlushInterval = 500 * time.Millisecond
	defaultQueueSize     = 4096
	defaultWorkers       = 1
	defaultTenantID      = "default"
	defaultBlockStatus   = http.StatusForbidden
	shadowFlushTimeout   = 2 * time.Second
)

func init() {
	caddy.RegisterModule(Handler{})
	httpcaddyfile.RegisterHandlerDirective("alderson", parseCaddyfile)
	// Run after authentication handlers and before reverse_proxy. Operators
	// can still override placement with the Caddyfile "order" option.
	httpcaddyfile.RegisterDirectiveOrder("alderson", httpcaddyfile.After, "forward_auth")
}

// Handler is the Caddy HTTP middleware that scores requests with aldersond.
type Handler struct {
	// Endpoint is the base URL of the aldersond HTTP listener.
	// Default: http://127.0.0.1:8080
	Endpoint string `json:"endpoint,omitempty"`

	// Mode is "shadow" (default) or "enforce".
	Mode string `json:"mode,omitempty"`

	// Timeout bounds each enforce-mode authorization call. Default: 100ms.
	Timeout caddy.Duration `json:"timeout,omitempty"`

	// FailOpen controls enforce-mode behavior when aldersond is unreachable
	// or slower than Timeout. Default: true.
	FailOpen *bool `json:"fail_open,omitempty"`

	// APIKey, when set, is sent as "Authorization: Bearer <key>".
	APIKey string `json:"api_key,omitempty"`

	// BatchSize is the shadow-mode flush threshold. Default: 32.
	BatchSize int `json:"batch_size,omitempty"`

	// FlushInterval is how often a partial shadow-mode batch is flushed.
	// Default: 500ms.
	FlushInterval caddy.Duration `json:"flush_interval,omitempty"`

	// QueueSize is the bounded shadow-mode event queue. Default: 4096.
	QueueSize int `json:"queue_size,omitempty"`

	// Workers is the number of shadow-mode flush workers. Default: 1.
	Workers int `json:"workers,omitempty"`

	// SkipPaths are request path prefixes that bypass scoring.
	SkipPaths []string `json:"skip_paths,omitempty"`

	// LogDetections writes non-allow decisions to Caddy's logger.
	// Default: true.
	LogDetections *bool `json:"log_detections,omitempty"`

	// TenantID is forwarded to aldersond. Default: "default".
	TenantID string `json:"tenant_id,omitempty"`

	// BlockStatus is the HTTP status returned when enforce mode denies a
	// request. Default: 403.
	BlockStatus int `json:"block_status,omitempty"`

	// IncludeResponse adds response status and latency to shadow-mode
	// events after the rest of the handler chain returns. Default: true.
	IncludeResponse *bool `json:"include_response,omitempty"`

	// IncludeBody copies a bounded request-body prefix into telemetry.
	// Default: false in shadow mode, true in enforce mode.
	IncludeBody *bool `json:"include_body,omitempty"`

	// MaxBodyBytes caps the body prefix inspected or scored. Default: 1024,
	// matching aldersond's HTTP external authorization handler.
	MaxBodyBytes int `json:"max_body_bytes,omitempty"`

	logger *zap.Logger
	client *Client
	queue  *eventQueue
	stats  *counters

	failOpen        bool
	logDetections   bool
	includeResponse bool
	includeBody     bool
}

// CaddyModule returns the Caddy module information.
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.alderson",
		New: func() caddy.Module { return new(Handler) },
	}
}

// Provision sets defaults, builds the HTTP client, and starts shadow-mode
// workers. Provision is also called during config validation, so workers
// must be stopped by Cleanup.
func (h *Handler) Provision(ctx caddy.Context) error {
	h.logger = ctx.Logger(h)
	h.stats = &counters{}

	repl := caddy.NewReplacer()
	h.Endpoint = strings.TrimSpace(repl.ReplaceAll(h.Endpoint, ""))
	h.APIKey = repl.ReplaceAll(h.APIKey, "")
	h.TenantID = strings.TrimSpace(repl.ReplaceAll(h.TenantID, ""))

	if h.Endpoint == "" {
		h.Endpoint = defaultEndpoint
	}
	if h.Mode == "" {
		h.Mode = modeShadow
	}
	h.Mode = strings.ToLower(strings.TrimSpace(h.Mode))
	if h.Timeout == 0 {
		h.Timeout = caddy.Duration(defaultTimeout)
	}
	if h.FailOpen == nil {
		v := true
		h.FailOpen = &v
	}
	h.failOpen = *h.FailOpen
	if h.BatchSize == 0 {
		h.BatchSize = defaultBatchSize
	}
	if h.FlushInterval == 0 {
		h.FlushInterval = caddy.Duration(defaultFlushInterval)
	}
	if h.QueueSize == 0 {
		h.QueueSize = defaultQueueSize
	}
	if h.Workers == 0 {
		h.Workers = defaultWorkers
	}
	if h.LogDetections == nil {
		v := true
		h.LogDetections = &v
	}
	h.logDetections = *h.LogDetections
	if h.TenantID == "" {
		h.TenantID = defaultTenantID
	}
	if h.BlockStatus == 0 {
		h.BlockStatus = defaultBlockStatus
	}
	if h.IncludeResponse == nil {
		v := true
		h.IncludeResponse = &v
	}
	h.includeResponse = *h.IncludeResponse
	if h.MaxBodyBytes == 0 {
		h.MaxBodyBytes = defaultMaxBodyBytes
	}
	if h.IncludeBody == nil {
		v := h.Mode == modeEnforce
		h.IncludeBody = &v
	}
	h.includeBody = *h.IncludeBody

	if err := h.Validate(); err != nil {
		return err
	}

	clientTimeout := time.Duration(h.Timeout)
	if h.Mode == modeShadow && clientTimeout < shadowFlushTimeout {
		clientTimeout = shadowFlushTimeout
	}
	client, err := NewClient(h.Endpoint, h.APIKey, clientTimeout)
	if err != nil {
		return err
	}
	h.client = client

	if h.Mode == modeShadow {
		h.queue = newEventQueue(
			h.client,
			h.BatchSize,
			h.QueueSize,
			h.Workers,
			time.Duration(h.FlushInterval),
			shadowFlushTimeout,
			h.logger,
			h.stats,
			h.logDetections,
		)
	}
	return nil
}

// Validate checks that the provisioned configuration is usable.
func (h *Handler) Validate() error {
	switch h.Mode {
	case modeShadow, modeEnforce:
	default:
		return fmt.Errorf("alderson mode must be %q or %q, got %q", modeShadow, modeEnforce, h.Mode)
	}
	parsed, err := url.Parse(h.Endpoint)
	if err != nil {
		return fmt.Errorf("alderson endpoint: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("alderson endpoint must be an http or https URL")
	}
	if parsed.Host == "" {
		return fmt.Errorf("alderson endpoint must include a host")
	}
	if h.Timeout <= 0 {
		return fmt.Errorf("alderson timeout must be positive")
	}
	if h.BatchSize <= 0 {
		return fmt.Errorf("alderson batch_size must be positive")
	}
	if h.FlushInterval <= 0 {
		return fmt.Errorf("alderson flush_interval must be positive")
	}
	if h.QueueSize <= 0 {
		return fmt.Errorf("alderson queue_size must be positive")
	}
	if h.BatchSize > h.QueueSize {
		return fmt.Errorf("alderson batch_size (%d) cannot exceed queue_size (%d)", h.BatchSize, h.QueueSize)
	}
	if h.Workers <= 0 {
		return fmt.Errorf("alderson workers must be positive")
	}
	if h.BlockStatus < 400 || h.BlockStatus > 599 {
		return fmt.Errorf("alderson block_status must be between 400 and 599")
	}
	if h.MaxBodyBytes < 0 {
		return fmt.Errorf("alderson max_body_bytes cannot be negative")
	}
	for _, p := range h.SkipPaths {
		if p == "" || !strings.HasPrefix(p, "/") {
			return fmt.Errorf("alderson skip_paths entries must be absolute paths, got %q", p)
		}
	}
	return nil
}

// Cleanup drains the shadow-mode queue and stops background workers.
func (h *Handler) Cleanup() error {
	if h.queue != nil {
		h.queue.stop()
		h.queue = nil
	}
	if h.client != nil && h.client.httpClient != nil {
		h.client.httpClient.CloseIdleConnections()
	}
	return nil
}

// Stats returns a snapshot of this handler's counters.
func (h *Handler) Stats() Stats {
	return h.stats.snapshot()
}

// ServeHTTP implements caddyhttp.MiddlewareHandler.
func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if skipPath(r.URL.Path, h.SkipPaths) {
		if h.stats != nil {
			h.stats.skipped.Add(1)
		}
		return next.ServeHTTP(w, r)
	}
	if h.Mode == modeEnforce {
		return h.serveEnforce(w, r, next)
	}
	return h.serveShadow(w, r, next)
}

func (h Handler) serveShadow(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	start := time.Now()
	captured := captureRequest(r, h.includeBody, h.MaxBodyBytes)

	if !h.includeResponse {
		h.enqueueShadow(captured, nil)
		return next.ServeHTTP(w, r)
	}

	rec := &statusRecorder{ResponseWriter: w}
	err := next.ServeHTTP(rec, r)
	status := rec.Status()
	captured.ts = start
	h.enqueueEvent(captured.scoreEvent(h.TenantID, &status))
	return err
}

func (h Handler) enqueueShadow(captured capturedRequest, status *int) {
	h.enqueueEvent(captured.scoreEvent(h.TenantID, status))
}

func (h Handler) enqueueEvent(ev ScoreEvent) {
	if h.queue == nil {
		return
	}
	_ = h.queue.tryEnqueue(ev)
}

func (h Handler) serveEnforce(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	captured := captureRequest(r, h.includeBody, h.MaxBodyBytes)

	timeout := time.Duration(h.Timeout)
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	result, err := h.client.ExtAuthz(ctx, ExtAuthzRequest{
		Method:   captured.method,
		URI:      captured.uri,
		ClientIP: captured.clientIP,
		TenantID: h.TenantID,
		Body:     captured.body,
	})
	if err != nil {
		if h.failOpen {
			if h.stats != nil {
				h.stats.enforceFailOpen.Add(1)
			}
			if h.logger != nil {
				h.logger.Warn("alderson enforce check failed; failing open",
					zap.String("method", captured.method),
					zap.String("uri", captured.uri),
					zap.String("client_ip", captured.clientIP),
					zap.Error(err),
				)
			}
			return next.ServeHTTP(w, r)
		}
		if h.stats != nil {
			h.stats.enforceFailClosed.Add(1)
		}
		if h.logger != nil {
			h.logger.Error("alderson enforce check failed; failing closed",
				zap.String("method", captured.method),
				zap.String("uri", captured.uri),
				zap.String("client_ip", captured.clientIP),
				zap.Error(err),
			)
		}
		return caddyhttp.Error(http.StatusServiceUnavailable, err)
	}

	if !result.Allowed {
		if h.stats != nil {
			h.stats.enforceDenied.Add(1)
		}
		if h.logger != nil {
			h.logger.Warn("alderson denied request",
				zap.String("mode", "enforce"),
				zap.String("tier", result.Decision.Tier),
				zap.Float32("event_score", result.Decision.EventScore),
				zap.Float32("entity_score", result.Decision.EntityScore),
				zap.String("entity_id", result.Decision.EntityID),
				zap.String("syntax_evidence", result.Decision.SyntaxEvidence),
				zap.String("method", captured.method),
				zap.String("uri", captured.uri),
				zap.String("client_ip", captured.clientIP),
				zap.Int("block_status", h.BlockStatus),
			)
		}
		return caddyhttp.Error(h.BlockStatus, fmt.Errorf("request denied by alderson"))
	}

	if h.stats != nil {
		h.stats.enforceAllowed.Add(1)
	}
	if h.logDetections && h.logger != nil && result.Decision.Tier != "" && result.Decision.Tier != "allow" && result.Decision.Tier != "allowlisted" {
		h.logger.Info("alderson detection",
			zap.String("mode", "enforce"),
			zap.String("tier", result.Decision.Tier),
			zap.Float32("event_score", result.Decision.EventScore),
			zap.Float32("entity_score", result.Decision.EntityScore),
			zap.String("entity_id", result.Decision.EntityID),
			zap.String("method", captured.method),
			zap.String("uri", captured.uri),
		)
	}
	return next.ServeHTTP(w, r)
}

// Interface guards.
var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.Validator             = (*Handler)(nil)
	_ caddy.CleanerUpper          = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
)
