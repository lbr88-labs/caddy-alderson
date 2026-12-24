package alderson

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestClientScoreBatchAndAuthzWireFormat(t *testing.T) {
	var sawAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case scoreBatchPath:
			var req batchRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode batch: %v", err)
			}
			if len(req.Events) != 1 || req.Events[0].Raw == "" || req.Events[0].Surface != "http_waf" {
				t.Errorf("unexpected batch payload: %+v", req)
			}
			_ = json.NewEncoder(w).Encode(batchResponse{Decisions: []Decision{{Tier: "watch", EntityScore: 1.5}}})
		case extAuthzPath:
			if r.Header.Get("X-Original-Method") != "GET" {
				t.Errorf("method header = %q", r.Header.Get("X-Original-Method"))
			}
			if r.Header.Get("X-Original-Uri") != "/search?q=1" {
				t.Errorf("uri header = %q", r.Header.Get("X-Original-Uri"))
			}
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(Decision{Tier: "auto_block", SyntaxEvidence: "sqli"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	client, err := NewClient(srv.URL, "abc123", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	decs, err := client.ScoreBatch(context.Background(), []ScoreEvent{{
		Raw:      "GET /search?q=1 HTTP/1.1",
		EntityID: "203.0.113.10",
		TenantID: "acme",
		Surface:  "http_waf",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(decs) != 1 || decs[0].Tier != "watch" {
		t.Fatalf("decisions = %+v", decs)
	}
	if sawAuth != "Bearer abc123" {
		t.Errorf("authorization = %q", sawAuth)
	}

	result, err := client.ExtAuthz(context.Background(), ExtAuthzRequest{
		Method:   "GET",
		URI:      "/search?q=1",
		ClientIP: "203.0.113.10",
		TenantID: "acme",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Allowed || result.Decision.Tier != "auto_block" {
		t.Fatalf("authz result = %+v", result)
	}
}
