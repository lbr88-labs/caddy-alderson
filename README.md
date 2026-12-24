# caddy-alderson

Caddy v2 HTTP middleware that connects Caddy to [Alderson](https://github.com/divergentlabsxyz/alderson) (`aldersond`), a self-hosted Rust + ONNX streaming security classifier.

The plugin has two modes:

- **`shadow`** (default): detection only. Requests are never delayed or failed by Alderson. Request metadata is queued and flushed to `aldersond` in the background.
- **`enforce`**: inline check through Alderson's HTTP external authorization endpoint before the rest of the handler chain.

Run Alderson in shadow mode on production traffic before turning on enforcement.

## Naming

| Item | Value |
|---|---|
| Repository | `caddy-alderson` |
| Go module | `github.com/lbr88-labs/caddy-alderson` |
| Caddy module ID | `http.handlers.alderson` |
| Caddyfile directive | `alderson` |

Caddy plugin repositories are usually named `caddy-<plugin>` (for example `caddy-dns/cloudflare`, `caddy-security`) or `<name>-caddy` (for example `coraza-caddy`). The Go module path is the import path `xcaddy` uses. The Caddy module ID is namespaced: HTTP handlers live under `http.handlers.*`, and the last label is lowercase. The Caddyfile directive is the short name operators type.

## Requirements

- Caddy 2.11.x
- Go 1.26 or later to build
- A running `aldersond` HTTP listener (default `http://127.0.0.1:8080`)

The plugin is compatible with `xcaddy` builds that also include `github.com/corazawaf/coraza-caddy/v2` and `github.com/caddy-dns/cloudflare`.

## Install

```bash
xcaddy build --with github.com/lbr88-labs/caddy-alderson
```

Build alongside Coraza and the Cloudflare DNS plugin:

```bash
xcaddy build \
  --with github.com/lbr88-labs/caddy-alderson \
  --with github.com/corazawaf/coraza-caddy/v2 \
  --with github.com/caddy-dns/cloudflare
```

From a local checkout:

```bash
xcaddy build --with github.com/lbr88-labs/caddy-alderson=.
```

## Caddyfile

By default the `alderson` directive runs after `forward_auth` and before `reverse_proxy`. Override that with the global [`order`](https://caddyserver.com/docs/caddyfile/options#order) option if needed.

### Shadow mode

```caddyfile
example.com {
	alderson {
		endpoint http://127.0.0.1:8080
		mode shadow
		batch_size 32
		flush_interval 500ms
		queue_size 4096
		skip_paths /healthz /metrics
		log_detections true
	}
	reverse_proxy 127.0.0.1:8081
}
```

Shadow mode copies method, host, path, query, client IP, user agent, and a small allowlist of safe headers into an Alderson `raw` event. The event is enqueued without waiting. A background worker flushes batches to `POST /v1/score/batch`. If the queue is full or `aldersond` is unreachable, the event is dropped, a counter is incremented, and a rate-limited warning is logged.

`Authorization`, `Cookie`, `Set-Cookie`, API-key headers, and common secret query parameters are omitted or replaced with `REDACTED` before telemetry is sent.

### Enforce mode

```caddyfile
example.com {
	alderson {
		endpoint http://127.0.0.1:8080
		mode enforce
		timeout 100ms
		fail_open true
		tenant_id acme
		block_status 403
		skip_paths /healthz
	}
	reverse_proxy 127.0.0.1:8081
}
```

Enforce mode calls `POST /v1/envoy/ext_authz` with:

- `X-Original-Method`
- `X-Original-Uri`
- `X-Forwarded-For`
- `X-Tenant-Id`
- the request body prefix (up to `max_body_bytes`, default 1024)

`aldersond` returns HTTP 403 only when the decision tier is `auto_block`. Any other successful score is allowed through. When Alderson denies a request, Caddy returns `block_status` (default 403) and logs the tier and scores.

If `aldersond` times out or is unreachable, `fail_open true` (the default) lets the request continue. Set `fail_open false` to fail closed with HTTP 503.

## Configuration

| Subdirective | JSON field | Default | Description |
|---|---|---|---|
| `endpoint` | `endpoint` | `http://127.0.0.1:8080` | Base URL of the `aldersond` HTTP listener |
| `mode` | `mode` | `shadow` | `shadow` or `enforce` |
| `timeout` | `timeout` | `100ms` | Enforce-mode authorization timeout |
| `fail_open` | `fail_open` | `true` | Continue the request if enforce mode cannot reach Alderson |
| `api_key` | `api_key` | empty | Sent as `Authorization: Bearer <key>` when set |
| `batch_size` | `batch_size` | `32` | Shadow-mode flush threshold |
| `flush_interval` | `flush_interval` | `500ms` | Shadow-mode flush interval for a partial batch |
| `queue_size` | `queue_size` | `4096` | Bound on the in-memory shadow queue |
| `workers` | `workers` | `1` | Shadow-mode flush workers |
| `skip_paths` | `skip_paths` | empty | Path prefixes that bypass scoring |
| `log_detections` | `log_detections` | `true` | Log non-allow decisions |
| `tenant_id` | `tenant_id` | `default` | Tenant forwarded to Alderson |
| `block_status` | `block_status` | `403` | Status returned when enforce mode denies a request |
| `include_response` | `include_response` | `true` | Attach response status to shadow events after the handler chain |
| `include_body` | `include_body` | shadow `false`, enforce `true` | Include a bounded request-body prefix |
| `max_body_bytes` | `max_body_bytes` | `1024` | Body prefix size, matching `aldersond` HTTP ext_authz |

`endpoint` and `api_key` accept Caddy placeholders such as `{env.ALDERSON_API_KEY}`.

A bare directive is valid and uses the defaults:

```caddyfile
alderson
```

The endpoint can also be the first argument:

```caddyfile
alderson http://127.0.0.1:8080
```

## Alderson API used by this plugin

| Mode | Endpoint | Success | Deny |
|---|---|---|---|
| shadow | `POST /v1/score/batch` with `{"events":[...]}` | HTTP 200 and `{"decisions":[...]}` | not applied to the client |
| shadow fallback | `POST /v1/score` | HTTP 200 decision object | not applied to the client |
| enforce | `POST /v1/envoy/ext_authz` | HTTP 200 | HTTP 403 when `tier` is `auto_block` |

Each score event uses the fields `aldersond` accepts: `raw`, `entity_id`, `tenant_id`, `surface` (`http_waf`), `target_id`, `ts`, `http_status`, `entity_role` (`external_ip`), and `asset_criticality`.

Current `aldersond` builds do not require an API key. `api_key` is still sent when configured so a reverse proxy or future authenticated listener can check it.

## Lifecycle

`Provision` applies defaults, builds the HTTP client, and starts shadow workers. `Validate` checks the configuration. `Cleanup` closes the queue, drains remaining events, and stops workers on config reload or shutdown.

## Development

```bash
go test -race ./...
go vet ./...
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
