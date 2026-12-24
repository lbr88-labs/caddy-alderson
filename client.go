package alderson

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	scorePath      = "/v1/score"
	scoreBatchPath = "/v1/score/batch"
	extAuthzPath   = "/v1/envoy/ext_authz"
	maxErrorBody   = 512
)

// ScoreEvent is the JSON body accepted by aldersond POST /v1/score and by
// each element of POST /v1/score/batch.
type ScoreEvent struct {
	Raw                string  `json:"raw"`
	EntityID           string  `json:"entity_id,omitempty"`
	TenantID           string  `json:"tenant_id,omitempty"`
	Surface            string  `json:"surface,omitempty"`
	TargetID           string  `json:"target_id,omitempty"`
	TS                 float64 `json:"ts,omitempty"`
	HTTPStatus         *int    `json:"http_status,omitempty"`
	EntityRole         string  `json:"entity_role,omitempty"`
	AssetCriticality   float32 `json:"asset_criticality,omitempty"`
	RouteExpectedProse bool    `json:"route_expected_prose,omitempty"`
}

// Decision is the JSON object returned by aldersond scoring and HTTP
// external authorization.
type Decision struct {
	TenantID       string  `json:"tenant_id"`
	EntityID       string  `json:"entity_id"`
	TargetID       string  `json:"target_id"`
	TS             float64 `json:"ts"`
	Surface        string  `json:"surface"`
	Tier           string  `json:"tier"`
	EventScore     float32 `json:"event_score"`
	EntityScore    float32 `json:"entity_score"`
	SyntaxHit      bool    `json:"syntax_hit"`
	SyntaxEvidence string  `json:"syntax_evidence"`
	LatencyMS      float64 `json:"latency_ms"`
}

type batchRequest struct {
	Events []ScoreEvent `json:"events"`
}

type batchResponse struct {
	Decisions []Decision `json:"decisions"`
}

type apiError struct {
	Error string `json:"error"`
}

// Client talks to an aldersond HTTP listener.
type Client struct {
	baseURL    string
	apiKey     string
	httpClient *http.Client
}

// NewClient returns a client for the aldersond endpoint. The timeout applies
// to each HTTP call. A non-positive timeout leaves the client without a
// deadline of its own; callers should still pass a context.
func NewClient(endpoint, apiKey string, timeout time.Duration) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if base == "" {
		return nil, fmt.Errorf("alderson endpoint is empty")
	}
	return &Client{
		baseURL: base,
		apiKey:  apiKey,
		httpClient: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				MaxIdleConns:          32,
				MaxIdleConnsPerHost:   8,
				IdleConnTimeout:       90 * time.Second,
				TLSHandshakeTimeout:   5 * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
				ForceAttemptHTTP2:     true,
			},
		},
	}, nil
}

// Score sends one event to POST /v1/score.
func (c *Client) Score(ctx context.Context, event ScoreEvent) (Decision, error) {
	var dec Decision
	if err := c.postJSON(ctx, scorePath, event, &dec); err != nil {
		return Decision{}, err
	}
	return dec, nil
}

// ScoreBatch sends events to POST /v1/score/batch. An empty batch is a no-op.
func (c *Client) ScoreBatch(ctx context.Context, events []ScoreEvent) ([]Decision, error) {
	if len(events) == 0 {
		return nil, nil
	}
	var resp batchResponse
	if err := c.postJSON(ctx, scoreBatchPath, batchRequest{Events: events}, &resp); err != nil {
		return nil, err
	}
	return resp.Decisions, nil
}

// ExtAuthzRequest is the Envoy-compatible HTTP external authorization check
// accepted by POST /v1/envoy/ext_authz.
type ExtAuthzRequest struct {
	Method   string
	URI      string
	ClientIP string
	TenantID string
	Body     []byte
}

// ExtAuthzResult is the outcome of an HTTP external authorization check.
// aldersond returns HTTP 403 only when the decision tier is auto_block;
// every other successful score is HTTP 200.
type ExtAuthzResult struct {
	Allowed  bool
	Status   int
	Decision Decision
}

// ExtAuthz calls POST /v1/envoy/ext_authz with the headers aldersond reads:
// X-Original-Method, X-Original-Uri, X-Forwarded-For, and X-Tenant-Id.
func (c *Client) ExtAuthz(ctx context.Context, req ExtAuthzRequest) (ExtAuthzResult, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+extAuthzPath, bytes.NewReader(req.Body))
	if err != nil {
		return ExtAuthzResult{}, err
	}
	httpReq.Header.Set("Content-Type", "application/octet-stream")
	if req.Method != "" {
		httpReq.Header.Set("X-Original-Method", req.Method)
	}
	if req.URI != "" {
		httpReq.Header.Set("X-Original-Uri", req.URI)
	}
	if req.ClientIP != "" {
		httpReq.Header.Set("X-Forwarded-For", req.ClientIP)
	}
	if req.TenantID != "" {
		httpReq.Header.Set("X-Tenant-Id", req.TenantID)
	}
	c.authorize(httpReq)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return ExtAuthzResult{}, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return ExtAuthzResult{}, err
	}

	var dec Decision
	if len(bytes.TrimSpace(body)) > 0 {
		_ = json.Unmarshal(body, &dec)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		allowed := dec.Tier != "auto_block"
		return ExtAuthzResult{Allowed: allowed, Status: resp.StatusCode, Decision: dec}, nil
	case http.StatusForbidden:
		return ExtAuthzResult{Allowed: false, Status: resp.StatusCode, Decision: dec}, nil
	default:
		return ExtAuthzResult{Status: resp.StatusCode, Decision: dec}, fmt.Errorf("alderson ext_authz: unexpected status %d: %s", resp.StatusCode, truncateBody(body))
	}
}

func (c *Client) postJSON(ctx context.Context, path string, payload any, dest any) error {
	buf, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	c.authorize(httpReq)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("alderson %s: unexpected status %d: %s", path, resp.StatusCode, truncateBody(body))
	}
	if dest == nil || len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, dest); err != nil {
		return fmt.Errorf("alderson %s: decode response: %w", path, err)
	}
	return nil
}

func (c *Client) authorize(req *http.Request) {
	if c.apiKey == "" {
		return
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
}

func truncateBody(body []byte) string {
	s := strings.TrimSpace(string(body))
	if len(s) > maxErrorBody {
		return s[:maxErrorBody] + "..."
	}
	if s == "" {
		return "<empty>"
	}
	var parsed apiError
	if json.Unmarshal(body, &parsed) == nil && parsed.Error != "" {
		return parsed.Error
	}
	return s
}
