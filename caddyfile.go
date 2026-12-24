package alderson

import (
	"strconv"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// UnmarshalCaddyfile implements caddyfile.Unmarshaler.
//
//	alderson [<endpoint>] {
//	    endpoint <url>
//	    mode shadow|enforce
//	    timeout <duration>
//	    fail_open <bool>
//	    api_key <key>
//	    batch_size <n>
//	    flush_interval <duration>
//	    queue_size <n>
//	    workers <n>
//	    skip_paths <path...>
//	    log_detections <bool>
//	    tenant_id <id>
//	    block_status <code>
//	    include_response <bool>
//	    include_body <bool>
//	    max_body_bytes <n>
//	}
func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	if !d.Next() {
		return d.Err("expected alderson directive")
	}
	if d.NextArg() {
		h.Endpoint = d.Val()
		if d.NextArg() {
			return d.ArgErr()
		}
	}
	for d.NextBlock(0) {
		key := d.Val()
		switch key {
		case "endpoint":
			val, err := oneArg(d)
			if err != nil {
				return err
			}
			h.Endpoint = val
		case "mode":
			val, err := oneArg(d)
			if err != nil {
				return err
			}
			h.Mode = strings.ToLower(val)
		case "timeout":
			dur, err := durationArg(d)
			if err != nil {
				return err
			}
			h.Timeout = caddy.Duration(dur)
		case "fail_open":
			val, err := boolArg(d, true)
			if err != nil {
				return err
			}
			h.FailOpen = &val
		case "api_key":
			val, err := oneArg(d)
			if err != nil {
				return err
			}
			h.APIKey = val
		case "batch_size":
			n, err := intArg(d)
			if err != nil {
				return err
			}
			h.BatchSize = n
		case "flush_interval":
			dur, err := durationArg(d)
			if err != nil {
				return err
			}
			h.FlushInterval = caddy.Duration(dur)
		case "queue_size":
			n, err := intArg(d)
			if err != nil {
				return err
			}
			h.QueueSize = n
		case "workers":
			n, err := intArg(d)
			if err != nil {
				return err
			}
			h.Workers = n
		case "skip_paths":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return d.ArgErr()
			}
			h.SkipPaths = append(h.SkipPaths, args...)
		case "log_detections":
			val, err := boolArg(d, true)
			if err != nil {
				return err
			}
			h.LogDetections = &val
		case "tenant_id":
			val, err := oneArg(d)
			if err != nil {
				return err
			}
			h.TenantID = val
		case "block_status":
			n, err := intArg(d)
			if err != nil {
				return err
			}
			h.BlockStatus = n
		case "include_response":
			val, err := boolArg(d, true)
			if err != nil {
				return err
			}
			h.IncludeResponse = &val
		case "include_body":
			val, err := boolArg(d, true)
			if err != nil {
				return err
			}
			h.IncludeBody = &val
		case "max_body_bytes":
			n, err := intArg(d)
			if err != nil {
				return err
			}
			h.MaxBodyBytes = n
		default:
			return d.Errf("unknown alderson subdirective %q", key)
		}
	}
	return nil
}

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var handler Handler
	if err := handler.UnmarshalCaddyfile(h.Dispenser); err != nil {
		return nil, err
	}
	return handler, nil
}

func oneArg(d *caddyfile.Dispenser) (string, error) {
	if !d.NextArg() {
		return "", d.ArgErr()
	}
	val := d.Val()
	if d.NextArg() {
		return "", d.ArgErr()
	}
	return val, nil
}

func intArg(d *caddyfile.Dispenser) (int, error) {
	val, err := oneArg(d)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(val)
	if err != nil {
		return 0, d.Errf("invalid integer %q: %v", val, err)
	}
	return n, nil
}

func durationArg(d *caddyfile.Dispenser) (caddy.Duration, error) {
	val, err := oneArg(d)
	if err != nil {
		return 0, err
	}
	dur, err := caddy.ParseDuration(val)
	if err != nil {
		return 0, d.Errf("invalid duration %q: %v", val, err)
	}
	return caddy.Duration(dur), nil
}

func boolArg(d *caddyfile.Dispenser, defaultVal bool) (bool, error) {
	if !d.NextArg() {
		return defaultVal, nil
	}
	val := d.Val()
	if d.NextArg() {
		return false, d.ArgErr()
	}
	parsed, err := strconv.ParseBool(val)
	if err != nil {
		return false, d.Errf("invalid boolean %q", val)
	}
	return parsed, nil
}

var _ caddyfile.Unmarshaler = (*Handler)(nil)
