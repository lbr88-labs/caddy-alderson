package alderson

import (
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func TestUnmarshalCaddyfileValid(t *testing.T) {
	input := `alderson http://127.0.0.1:8080 {
		mode enforce
		timeout 75ms
		fail_open false
		api_key secret-token
		batch_size 16
		flush_interval 250ms
		queue_size 1024
		workers 2
		skip_paths /healthz /metrics
		log_detections true
		tenant_id acme
		block_status 403
		include_response true
		include_body true
		max_body_bytes 512
	}`

	var h Handler
	if err := h.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if h.Endpoint != "http://127.0.0.1:8080" {
		t.Errorf("endpoint = %q", h.Endpoint)
	}
	if h.Mode != "enforce" {
		t.Errorf("mode = %q", h.Mode)
	}
	if h.Timeout == 0 {
		t.Error("timeout was not parsed")
	}
	if h.FailOpen == nil || *h.FailOpen {
		t.Errorf("fail_open = %v, want false", h.FailOpen)
	}
	if h.APIKey != "secret-token" {
		t.Errorf("api_key = %q", h.APIKey)
	}
	if h.BatchSize != 16 || h.QueueSize != 1024 || h.Workers != 2 {
		t.Errorf("batch/queue/workers = %d/%d/%d", h.BatchSize, h.QueueSize, h.Workers)
	}
	if len(h.SkipPaths) != 2 || h.SkipPaths[0] != "/healthz" || h.SkipPaths[1] != "/metrics" {
		t.Errorf("skip_paths = %#v", h.SkipPaths)
	}
	if h.TenantID != "acme" {
		t.Errorf("tenant_id = %q", h.TenantID)
	}
	if h.BlockStatus != 403 {
		t.Errorf("block_status = %d", h.BlockStatus)
	}
	if h.MaxBodyBytes != 512 {
		t.Errorf("max_body_bytes = %d", h.MaxBodyBytes)
	}
}

func TestUnmarshalCaddyfileDefaultsAndFlags(t *testing.T) {
	var h Handler
	if err := h.UnmarshalCaddyfile(caddyfile.NewTestDispenser("alderson")); err != nil {
		t.Fatalf("bare directive: %v", err)
	}

	input := `alderson {
		endpoint http://alderson.example.com:8080
		fail_open
		log_detections false
		skip_paths /healthz
		skip_paths /ready
	}`
	h = Handler{}
	if err := h.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err != nil {
		t.Fatalf("block: %v", err)
	}
	if h.Endpoint != "http://alderson.example.com:8080" {
		t.Errorf("endpoint = %q", h.Endpoint)
	}
	if h.FailOpen == nil || !*h.FailOpen {
		t.Errorf("fail_open flag = %v, want true", h.FailOpen)
	}
	if h.LogDetections == nil || *h.LogDetections {
		t.Errorf("log_detections = %v, want false", h.LogDetections)
	}
	if len(h.SkipPaths) != 2 {
		t.Errorf("skip_paths = %#v", h.SkipPaths)
	}
}

func TestUnmarshalCaddyfileInvalid(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{"unknown subdirective", "alderson {\n\tnope true\n}"},
		{"bad mode value missing", "alderson {\n\tmode\n}"},
		{"bad timeout", "alderson {\n\ttimeout nope\n}"},
		{"bad fail_open", "alderson {\n\tfail_open maybe\n}"},
		{"bad batch_size", "alderson {\n\tbatch_size abc\n}"},
		{"extra args", "alderson http://127.0.0.1:8080 extra"},
		{"skip_paths missing", "alderson {\n\tskip_paths\n}"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var h Handler
			if err := h.UnmarshalCaddyfile(caddyfile.NewTestDispenser(tc.input)); err == nil {
				t.Fatalf("expected error for %q", tc.input)
			}
		})
	}
}

func TestValidateRejectsBadConfig(t *testing.T) {
	cases := []Handler{
		{Mode: "inline", Endpoint: defaultEndpoint, Timeout: 1, BatchSize: 1, FlushInterval: 1, QueueSize: 1, Workers: 1, BlockStatus: 403},
		{Mode: modeShadow, Endpoint: "ftp://127.0.0.1:8080", Timeout: 1, BatchSize: 1, FlushInterval: 1, QueueSize: 1, Workers: 1, BlockStatus: 403},
		{Mode: modeShadow, Endpoint: defaultEndpoint, Timeout: 1, BatchSize: 8, FlushInterval: 1, QueueSize: 4, Workers: 1, BlockStatus: 403},
		{Mode: modeShadow, Endpoint: defaultEndpoint, Timeout: 1, BatchSize: 1, FlushInterval: 1, QueueSize: 1, Workers: 1, BlockStatus: 200},
		{Mode: modeShadow, Endpoint: defaultEndpoint, Timeout: 1, BatchSize: 1, FlushInterval: 1, QueueSize: 1, Workers: 1, BlockStatus: 403, SkipPaths: []string{"healthz"}},
	}
	for i, h := range cases {
		if err := h.Validate(); err == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
}

func TestCaddyfileAdaptShadowAndEnforce(t *testing.T) {
	for _, mode := range []string{"shadow", "enforce"} {
		input := "example.com {\n\talderson {\n\t\tendpoint http://127.0.0.1:8080\n\t\tmode " + mode + "\n\t}\n\treverse_proxy 127.0.0.1:9000\n}\n"
		adapter := caddyfile.Adapter{ServerType: httpcaddyfile.ServerType{}}
		out, warnings, err := adapter.Adapt([]byte(input), nil)
		if err != nil {
			t.Fatalf("mode %s adapt: %v", mode, err)
		}
		if len(warnings) > 0 {
			t.Logf("mode %s warnings: %v", mode, warnings)
		}
		body := string(out)
		if !strings.Contains(body, `"handler":"alderson"`) && !strings.Contains(body, `"handler": "alderson"`) {
			t.Fatalf("mode %s adapted config missing alderson handler: %s", mode, body)
		}
		if !strings.Contains(body, `"mode":"`+mode+`"`) && !strings.Contains(body, `"mode": "`+mode+`"`) {
			t.Fatalf("mode %s adapted config missing mode: %s", mode, body)
		}
	}
}
