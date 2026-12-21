# MCP OAuth 2.1 Security Gateway

A clean-room, production-grade Go security gateway for Model Context Protocol (MCP) servers. It implements OAuth 2.1 with mandatory PKCE `S256`, RFC 8707 audience binding, rotating refresh-token families, bound agent identities, explicit-deny-overrides-allow tool policy, request/response guardrails, encrypted append-only audit trails, OpenTelemetry tracing, bounded Prometheus metrics, and an ECS Fargate/RDS deployment stack for the `aws-zero-trust-landing-zone-tf` Project 1 landing zone.

## Executive Overview

Autonomous agents increasingly invoke MCP tools with real side effects: reading customer records, updating tickets, or triggering refunds. Static API keys and coarse MCP server access cannot express which agent is acting, for which tenant, on which tool, with what data-handling constraints. This repository provides the missing enforcement layer between agents and MCP servers:

- **OAuth 2.1 authorization server** with authorization code + mandatory PKCE `S256`, strict registered redirect URIs, explicit `resource`/audience binding, single-use hashed codes, rotating hashed refresh tokens, replay-triggered family revocation, and Ed25519 (EdDSA) access JWTs.
- **Policy-enforcing MCP proxy** with a default-deny JSON-RPC method allowlist (`initialize`, `notifications/initialized`, `ping`, `tools/list`), full `tools/call` RBAC/ABAC evaluation, per-tool token-bucket rate limits, strict JSON-RPC validation, and bounded request bodies.
- **Redaction and encrypted audit** using trace-only policy argument redaction + PII/secret scrubbing, AES-256-GCM envelope encryption with per-record DEKs and canonical AAD, and PostgreSQL `UPDATE`/`DELETE`/`TRUNCATE` immutability triggers.
- **Observability** with W3C trace context propagation, spans across HTTP/OAuth/policy/audit/upstream proxy, structured `slog` `trace_id`/`span_id` correlation, optional OTLP/HTTP export, and an isolated Prometheus metrics listener with strictly bounded low-cardinality labels.
- **Deployable infrastructure** in `deploy/terraform/` that consumes Project 1 VPC/KMS outputs to run the distroless, non-root gateway on ECS Fargate in private subnets with KMS-encrypted RDS PostgreSQL 16, AWS Secrets Manager, CloudWatch Logs, HTTPS-only ALB, and WAF.

See [ADR-001](docs/adr/ADR-001-oauth21-pkce-and-bound-agent-identity.md), [ADR-002](docs/adr/ADR-002-oauth21-pkce-and-refresh-rotation.md), and [ADR-003](docs/adr/ADR-003-envelope-encryption-and-append-only-audit.md) for the decision records and threat models.

## Architecture

```mermaid
flowchart LR
    subgraph Clients["Agents / Clients"]
        Agent["MCP Agent<br/>PKCE public client"]
        Prom["Internal Prometheus<br/>scraper"]
    end

    subgraph Ingress["Ingress"]
        ALB["HTTPS-only ALB :443<br/>TLS 1.2+ / WAFv2"]
    end

    subgraph Gateway["MCP OAuth 2.1 Security Gateway (distroless, non-root :8080)"]
        MW["HTTP middleware<br/>W3C trace context · metrics · access log"]
        OAuth["OAuth 2.1 service<br/>PKCE S256 · codes · refresh families · Ed25519 JWT"]
        Auth["Bound-agent auth<br/>signature · iss/aud/exp · sub/agent · active sid"]
        Policy["Policy engine<br/>deny-overrides · scopes · roles · ABAC"]
        Guard["Guardrails<br/>JSON-RPC · body limit · rate limit · redaction"]
        Audit["Audit recorder<br/>AES-256-GCM envelope"]
        Proxy["MCP proxy<br/>default-deny method allowlist"]
        Metrics["Dedicated metrics listener :9090<br/>/metrics only"]
        Obs["slog context handler +<br/>OpenTelemetry SDK"]
    end

    subgraph Data["State & Observability"]
        PG[("PostgreSQL 16<br/>hashed codes/refresh tokens<br/>append-only audit_events")]
        Logs["CloudWatch Logs (KMS)<br/>JSON slog"]
        OTLP["OTLP/HTTP collector<br/>(optional; no-export default)"]
    end

    Upstream["MCP Upstream Server<br/>HTTPS TLS 1.2+"]

    Agent -->|"authorize / token / revoke"| ALB
    Agent -->|"Bearer JWT /mcp"| ALB
    ALB --> MW
    MW --> OAuth
    MW --> Auth
    Auth --> Policy
    Policy --> Guard
    Guard --> Proxy
    Guard --> Audit
    OAuth --> PG
    Auth --> PG
    Audit --> PG
    Proxy -->|"JSON-RPC + traceparent<br/>no Authorization forwarded"| Upstream
    MW --> Obs
    Obs --> Logs
    Obs --> OTLP
    Prom -->|"internal only :9090/metrics"| Metrics
    Metrics --> Gateway
```

## Threat Model & Security Guarantees

| Threat | Control | Evidence |
| --- | --- | --- |
| Stolen authorization code or token replay | Single-use codes stored only as SHA-256 hashes; replay revokes the issued family and audits `oauth.auth_code.replay` | `internal/oauth/service.go`, `internal/oauth/service_test.go` |
| PKCE downgrade / public client interception | Only `S256` accepted; 43-char challenge; constant-time verifier check; `plain`/missing PKCE rejected | `internal/oauth/pkce.go`, `internal/oauth/pkce_test.go` |
| Refresh-token theft or replay | Rotating opaque tokens stored as SHA-256 hashes; reuse of rotated/revoked token revokes whole `family_id`, audits `oauth.refresh_token.reuse`, and invalidates access JWTs via active `sid` check | `internal/oauth/service.go`, `internal/store/postgres/postgres.go`, `internal/policy/middleware.go` |
| Token substitution across audiences | Required explicit `resource` equals configured audience and client `allowed_audiences`; JWT `aud` bound and verified | `internal/oauth/service.go`, `internal/oauth/jwt.go` |
| Forged/`alg:none`/tampered JWT | Fixed `EdDSA`/`JWT` header, ed25519 signature verified before claims; `iss`, `aud`, `exp`, `iat`, `jti`, `scope`, `agent_id`, `sid`, `client_id` validated | `internal/oauth/jwt_test.go`, `internal/policy/middleware_test.go` |
| Unbound agent or scope escalation | Client bound to one `agent_id`; agent must exist with `subject == agent:<id>`; token scopes must be subset of agent policy scopes | `internal/policy/middleware.go`, `internal/policy/policy_test.go` |
| Arbitrary MCP method proxying | Default-deny method allowlist; `tools/call` goes through policy; unknown methods return `403 method_denied` and are encrypted-audited | `internal/server/mcp.go`, `internal/server/observability_test.go` |
| Tool authorization bypass / order confusion | All matching rules evaluated; any matching `deny` overrides `allow`; default deny; required scopes and roles enforced | `internal/policy/policy.go`, `internal/policy/condition.go` |
| Slowloris / oversized body / malformed JSON-RPC | `http.Server` timeouts; `http.MaxBytesReader` (413); strict JSON-RPC envelope/response validation (400/502) | `internal/server/server.go`, `internal/guardrails/jsonrpc.go` |
| Tool abuse / resource exhaustion | Per-agent/per-tool token-bucket limiter returning `429` + `Retry-After` | `internal/guardrails/ratelimit.go`, `internal/server/mcp_test.go` |
| PII/token leakage in logs or traces | Trace-only PII/secret scrubbing + policy argument paths (`mask`, keyed HMAC `hash`, `remove`); access logs only bounded fields; tokens never logged | `internal/guardrails/redact.go`, `internal/observability/middleware.go` |
| Plaintext audit data in DB/backups | Per-record random DEK + 12-byte AES-256-GCM nonce; canonical AAD bound to `event_id` + `agent_id`; no plaintext trace column | `internal/crypto/envelope/`, `internal/audit/audit.go` |
| Audit tampering/deletion | PostgreSQL `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE` triggers raise `audit_events is append-only` | `migrations/0001_initial_schema.up.sql`, `internal/store/postgres/postgres_integration_test.go` |
| Upstream TLS downgrade / SSRF redirect | Upstream `http.Transport` enforces `TLSClientConfig.MinVersion = tls.VersionTLS12`; redirects disabled; upstream URL is validated operator configuration; client Authorization header not forwarded | `internal/server/mcp.go`, `deploy/terraform/network.tf` |
| Secret sprawl / static credentials | Public clients with PKCE; Secrets Manager for signing seed/KEK/DB URL in deployment; no AWS credentials in code; Gitleaks gate | `deploy/terraform/secrets.tf`, `.github/workflows/ci.yml` |
| Container compromise | Distroless static non-root image (`65532:65532`), read-only root filesystem, no shell, ECS Exec disabled, task role has zero AWS permissions | `Dockerfile`, `deploy/terraform/ecs.tf`, `deploy/terraform/iam.tf` |

## OAuth 2.1 & MCP Sequences

```mermaid
sequenceDiagram
    autonumber
    participant Agent as MCP Agent (public client)
    participant GW as Gateway
    participant DB as PostgreSQL
    Agent->>GW: GET/POST /oauth/authorize (client_id, exact redirect_uri, PKCE S256, resource, scope)
    GW->>DB: Load oauth_clients + verify agent binding/scopes/audience
    GW->>DB: Store SHA-256(auth code), challenge, audience, scopes
    GW-->>Agent: 302 redirect_uri?code=...&state=...
    Agent->>GW: POST /oauth/token (code, code_verifier, redirect_uri, client_id)
    GW->>DB: Atomic ConsumeAuthCode (single use, binds family_id)
    GW->>GW: Verify PKCE S256 constant-time; sign Ed25519 JWT (iss,sub,aud,exp,iat,jti,scope,agent_id,sid,client_id)
    GW->>DB: Store SHA-256(refresh token) in family
    GW-->>Agent: access_token + rotating refresh_token (no-store)
    Agent->>GW: POST /mcp (Bearer JWT, JSON-RPC tools/call)
    GW->>DB: IsTokenFamilyActive(sid)
    GW->>GW: Verify JWT claims + policy + guardrails
    GW->>GW: Encrypt trace envelope -> INSERT audit_events
    GW-->>Agent: JSON-RPC 200 result
    Agent->>GW: POST /oauth/token (refresh_token)
    GW->>DB: Atomic RotateRefreshToken (old -> replaced_by_hash, new row)
    GW-->>Agent: new access_token + new refresh_token
    Agent->>GW: Replay old refresh_token
    GW->>DB: Revoke entire family_id
    GW-->>Agent: 400 invalid_grant (family + access JWT invalid)
```

```mermaid
sequenceDiagram
    autonumber
    participant Agent as Agent
    participant HTTP as HTTP Middleware
    participant Auth as Auth + Policy
    participant Guard as Guardrails
    participant Proxy as MCP Proxy
    participant Up as Upstream MCP (TLS 1.2+)
    participant Audit as Audit Recorder
    Agent->>HTTP: POST /mcp + traceparent + Authorization
    HTTP->>HTTP: Extract W3C traceparent, start HTTP span
    HTTP->>Auth: auth.verify span -> verify JWT + active sid
    Auth->>Auth: mcp.dispatch -> policy.authorize (spans)
    alt tools/call
        Auth->>Guard: Parse tool name/arguments
        Auth->>Auth: Explicit deny overrides allow / scopes / roles / ABAC
        Auth->>Guard: Token-bucket rate limit; redacted trace copy
    else unknown method
        Auth-->>Agent: 403 method_denied + audit event
    end
    Guard->>Proxy: Validated JSON-RPC envelope
    Proxy->>Up: POST upstream + traceparent (no Authorization)
    Up-->>Proxy: JSON-RPC response
    Proxy->>Proxy: Validate JSON-RPC response + scrub trace copy
    Proxy->>Audit: audit.record -> audit.encrypt -> audit.persist
    Audit-->>Proxy: encrypted row stored
    Proxy-->>Agent: 200 JSON-RPC response (forwarded payload intact)
```

## API Surface

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/.well-known/oauth-authorization-server` | OAuth metadata (`S256` only, public clients `none`) |
| `GET`, `POST` | `/oauth/authorize` | Validate client, exact redirect URI, PKCE S256, resource/audience, scopes; return `302` with single-use code |
| `POST` | `/oauth/token` | `authorization_code` exchange and rotating `refresh_token` grants |
| `POST` | `/oauth/revoke` | Idempotent refresh-token family revocation (`200` regardless of token state) |
| `POST` | `/mcp` | Bearer-authenticated, method-allowlisted, policy-enforced MCP JSON-RPC 2.0 proxy |
| `GET` | `/healthz` | Liveness probe (public listener) — `200 {"status":"ok"}` |
| `GET` | `/readyz` | Readiness probe (public listener, checks store) — `200 {"status":"ready","checks":{"store":"ok"}}` or `503` |
| `GET` | `/metrics` | Prometheus exposition on the **dedicated internal listener** only (`GATEWAY_METRICS_ADDR`, default `:9090`); public listener returns `404` |

[`api/openapi.yaml`](api/openapi.yaml) is the OpenAPI 3.1.0 contract. Dynamic client registration and a user login/consent UI are intentionally out of scope; operators provision rows in `oauth_clients` (or `Store.CreateClient` in memory tests). Clients are public agent clients identified by `client_id`, bound to one policy `agent_id`, and constrained by `redirect_uris`, `allowed_audiences`, and `allowed_scopes`.

## Local Quickstart & End-to-End `curl` Demo

Requirements: Go `1.27.5`, Docker with Compose v2, `curl`, `openssl`, and GNU Make (optional).

### Fast automated demo

```bash
bash scripts/e2e-demo.sh
```

The script generates ephemeral signing/KEK material at runtime (never hard-coded), builds the local gateway and loopback mock MCP upstream, starts PostgreSQL 16 via Docker Compose, registers the demo OAuth client, and exercises through `curl`:

1. `GET /oauth/authorize` with PKCE `S256` → `302` code
2. `POST /oauth/token` with code verifier → access JWT + refresh token
3. `POST /mcp` `tools/call` → policy, guardrails, audit, upstream proxy
4. `POST /oauth/token` refresh → rotated refresh token
5. Replay old refresh token → `400 invalid_grant`, entire family revoked, next MCP call with the new access token → `401`
6. `POST /oauth/revoke` → `200` idempotent
7. Public `/metrics` → `404`; internal `:19090/metrics` → `200` with expected series

Expected final lines:

```text
e2e_demo=PASS
authorize=302_code_issued
token_exchange=200_tokens_issued
mcp_tools_call=200_allowed_and_audited
refresh_rotation=200_new_refresh_token
refresh_reuse=400_invalid_grant_family_revoked
mcp_after_family_revocation=401
revoke=200
public_metrics=404_expected_404
internal_metrics=200_required_series_present
```

### Manual Docker Compose quickstart

```bash
docker compose up -d --wait postgres

# Generate ephemeral local dev material at runtime (never commit keys).
export GATEWAY_JWT_PRIVATE_KEY="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')"
export GATEWAY_TRACE_KEK="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')"
export GATEWAY_ENV=development
export GATEWAY_HTTP_ADDR=127.0.0.1:18080
export GATEWAY_METRICS_ADDR=127.0.0.1:19090
export GATEWAY_DATABASE_URL='postgres://mcp_gateway_dev:localdevpassword@127.0.0.1:5432/mcp_gateway_dev?sslmode=disable'
export GATEWAY_OAUTH_ISSUER='http://127.0.0.1:18080'
export GATEWAY_AUDIENCE='http://127.0.0.1:18080/mcp'
export GATEWAY_UPSTREAM_MCP_URL='http://127.0.0.1:19000/mcp'
export GATEWAY_TRACE_KEY_ID=local-dev-e2e

# Start the loopback mock MCP upstream and gateway.
DEV_UPSTREAM_ADDR=127.0.0.1:19000 go run ./cmd/dev-upstream &
go run ./cmd/gateway &
```

Wait until `curl -fsS http://127.0.0.1:18080/healthz` returns `{"status":"ok"}`. The gateway applies embedded migrations on startup; register the demo client bound to the example policy agent `support-triage`:

```bash
docker compose exec -T postgres psql -U mcp_gateway_dev -d mcp_gateway_dev <<'SQL'
INSERT INTO oauth_clients (client_id, client_name, agent_id, redirect_uris, allowed_audiences, allowed_scopes, enabled)
VALUES (
  'support-triage-client', 'E2E demo client', 'support-triage',
  ARRAY['http://127.0.0.1:18080/callback'],
  ARRAY['http://127.0.0.1:18080/mcp'],
  ARRAY['mcp:tools:read', 'mcp:tools:call'], true
) ON CONFLICT (client_id) DO NOTHING;
SQL
```

Run the OAuth + MCP flow with `curl`:

```bash
# 1) PKCE S256 verifier/challenge (43 characters each for S256).
VERIFIER="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')"
CHALLENGE="$(printf '%s' "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')"

# 2) Authorize (do not follow redirects; capture Location code).
curl -sS -D - -o /dev/null -G 'http://127.0.0.1:18080/oauth/authorize' \
  --data-urlencode 'response_type=code' \
  --data-urlencode 'client_id=support-triage-client' \
  --data-urlencode 'redirect_uri=http://127.0.0.1:18080/callback' \
  --data-urlencode 'scope=mcp:tools:read mcp:tools:call' \
  --data-urlencode 'state=demo-state' \
  --data-urlencode "code_challenge=${CHALLENGE}" \
  --data-urlencode 'code_challenge_method=S256' \
  --data-urlencode 'resource=http://127.0.0.1:18080/mcp'
# Copy the code query value from the Location header, then:
CODE='<code-from-location>'

# 3) Token exchange -> access_token + refresh_token.
curl -sS -X POST 'http://127.0.0.1:18080/oauth/token' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode "code=${CODE}" \
  --data-urlencode 'redirect_uri=http://127.0.0.1:18080/callback' \
  --data-urlencode 'client_id=support-triage-client' \
  --data-urlencode "code_verifier=${VERIFIER}" \
  --data-urlencode 'resource=http://127.0.0.1:18080/mcp'
# Use the returned access_token and refresh_token below.
ACCESS_TOKEN='<access-token>'
REFRESH_TOKEN='<refresh-token>'

# 4) MCP tools/call with trace context.
curl -sS -X POST 'http://127.0.0.1:18080/mcp' \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  -H 'Content-Type: application/json' \
  -H 'traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01' \
  --data '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tickets.read","arguments":{"tenant":"acme-dev","customer":{"email":"alice@example.com"}}}}'

# 5) Rotate the refresh token.
curl -sS -X POST 'http://127.0.0.1:18080/oauth/token' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=refresh_token' \
  --data-urlencode "refresh_token=${REFRESH_TOKEN}" \
  --data-urlencode 'client_id=support-triage-client'

# 6) Replaying the old refresh token revokes the family -> 400 invalid_grant.
curl -i -X POST 'http://127.0.0.1:18080/oauth/token' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=refresh_token' \
  --data-urlencode "refresh_token=${REFRESH_TOKEN}" \
  --data-urlencode 'client_id=support-triage-client'

# 7) Metrics: public 404, internal 200.
curl -s -o /dev/null -w 'public=%{http_code}\n' 'http://127.0.0.1:18080/metrics'
curl -sS 'http://127.0.0.1:19090/metrics' | grep -E '^gateway_'
```

The `cmd/dev-upstream` server is a loopback-only development mock; for a real MCP server set `GATEWAY_UPSTREAM_MCP_URL` to its HTTPS endpoint. The example policy (`configs/policy.example.json`) permits `tickets.read` for `support-triage` when `agent.attributes.tenant == arguments.tenant`, with argument redaction and rate limiting.

## Observability Reference

### Tracing & structured logging

- `internal/observability` configures an OpenTelemetry SDK `TracerProvider` with resource attributes `service.name` (`OTEL_SERVICE_NAME`, default `mcp-oauth21-security-gateway`) and `deployment.environment.name`.
- **`OTEL_EXPORTER_OTLP_ENDPOINT` unset/empty:** safe local/no-export default — spans still generate valid W3C trace IDs and propagate `traceparent`, but no network exporter is started, so dev and distroless runtime work without a collector.
- **`OTEL_EXPORTER_OTLP_ENDPOINT` set:** must be an `http://` or `https://` URL; OTLP/HTTP batch export posts to `<base-path>/v1/traces` (existing `/v1/traces` suffix preserved).
- Inbound `traceparent`/`tracestate` are extracted using the W3C TraceContext propagator; outgoing upstream MCP calls inject a `traceparent` for the upstream client span.
- Spans: `HTTP <METHOD> <route>` (server), `auth.verify`, `mcp.dispatch`, `policy.authorize`, `mcp.upstream.request` (client), `audit.record`, `audit.encrypt`, `audit.persist`, `oauth.authorize`, `oauth.token`, `oauth.revoke`.
- `log/slog` is wrapped with `observability.NewContextHandler`, adding `trace_id` and `span_id` fields whenever logs are emitted with a span-bearing context. Request-path logs and the per-request access log use context logging; they contain only bounded fields (`method`, `route`, `status`, `duration_ms`, `trace_id`, `span_id`) and never headers, query strings, bodies, tokens, or PII.
- Span attributes are bounded and safe: HTTP method/route/status, `auth.outcome`, `policy.decision`/`policy.reason`, `mcp.method` (allowlist label or `other`), upstream host/outcome/status, and audit event type/outcome. No raw agent IDs, token values, scopes, arguments, or queries.

### Prometheus metrics

The metrics server listens only on `GATEWAY_METRICS_ADDR` (default `:9090`) and serves only `GET /metrics` from a dedicated registry. The public listener does not route `/metrics`; in Terraform, port `9090` is not attached to the ALB and security-group ingress is limited to `metrics_allowed_cidrs`.

| Metric | Type | Bounded labels | Meaning |
| --- | --- | --- | --- |
| `gateway_http_requests_total` | Counter | `method` (`GET`/`POST`/`OTHER`), `route` (`well-known`, `oauth_authorize`, `oauth_token`, `oauth_revoke`, `mcp`, `healthz`, `readyz`, `unmatched`), `status_class` (`2xx`/`3xx`/`4xx`/`5xx`/`other`) | HTTP requests on the public gateway listener |
| `gateway_http_request_duration_seconds` | Histogram | `method`, `route` | HTTP latency on the public listener |
| `gateway_oauth_events_total` | Counter | `event` (`authorize`, `token_issued`, `refresh_rotated`, `refresh_reuse_detected`, `revoked`, `rejected`) | OAuth 2.1 lifecycle events |
| `gateway_oauth_rejections_total` | Counter | `reason` (bounded OAuth error codes or `other`) | Rejected OAuth requests |
| `gateway_mcp_decisions_total` | Counter | `decision` (`allow`, `deny`, `method_denied`, `rate_limited`, `invalid_request`, `upstream_error`) | MCP proxy decisions/outcomes |
| `gateway_audit_operations_total` | Counter | `operation` (`encrypt`, `persist`), `outcome` (`success`, `error`) | Audit encryption/persistence outcomes |

Any unexpected label value is normalized to `other`/`unmatched`. Labels never include agent/user/client IDs, tool names, raw paths, arguments, query strings, or token values.

### Probes

- `GET /healthz` on the public listener: liveness, `200 {"status":"ok"}`, `Cache-Control: no-store`, JSON content type.
- `GET /readyz` on the public listener: readiness, `200 {"status":"ready","checks":{"store":"ok"}}` when store connectivity succeeds, `503 {"status":"not_ready","checks":{"store":"unavailable"}}` on store ping failure. Both paths remain on the public listener (and are documented in `api/openapi.yaml`/README); `/metrics` is not.

## Configuration

| Environment variable | Default | Description |
| --- | --- | --- |
| `GATEWAY_HTTP_ADDR` | `:8080` | Public HTTP listen address (`host:port`, port `1`–`65535`) |
| `GATEWAY_METRICS_ADDR` | `:9090` | Dedicated internal metrics listener (must differ from `GATEWAY_HTTP_ADDR`) |
| `GATEWAY_ENV` | `development` | `development`, `test`, `staging`, `production` |
| `GATEWAY_SHUTDOWN_TIMEOUT` | `10s` | Graceful shutdown deadline for both listeners |
| `GATEWAY_HTTP_READ_HEADER_TIMEOUT` | `5s` | Maximum time to read request headers |
| `GATEWAY_HTTP_READ_TIMEOUT` | `15s` | Maximum time to read the full request |
| `GATEWAY_HTTP_WRITE_TIMEOUT` | `15s` | Maximum time to write the response |
| `GATEWAY_HTTP_IDLE_TIMEOUT` | `60s` | Maximum idle keep-alive time |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `""` | Optional OTLP/HTTP base URL; empty = local no-export tracing |
| `OTEL_SERVICE_NAME` | `mcp-oauth21-security-gateway` | `service.name` resource attribute |
| `GATEWAY_DATABASE_URL` | `""` (in-memory store) | PostgreSQL DSN; required in staging/production. Startup applies pending embedded migrations. |
| `GATEWAY_POLICY_PATH` | `configs/policy.example.json` | Policy file validated against the embedded Draft 2020-12 schema |
| `GATEWAY_OAUTH_ISSUER` | `http://localhost:8080` | OAuth issuer URL and JWT `iss`; explicit value required in staging/production |
| `GATEWAY_AUDIENCE` | `http://localhost:8080/mcp` | Required `resource`/JWT `aud`; explicit value required in staging/production |
| `GATEWAY_JWT_PRIVATE_KEY` | `""` | Unpadded base64url 32-byte Ed25519 seed; required in staging/production |
| `GATEWAY_TRACE_KEK` | `""` | Unpadded base64url 32-byte AES-256 KEK; required in staging/production |
| `GATEWAY_TRACE_KEY_ID` | `local-dev-v1` | Key identifier stored with encrypted audit rows |
| `GATEWAY_UPSTREAM_MCP_URL` | `""` | Upstream MCP HTTP(S) endpoint; `/mcp` returns `503` if unset; required in staging/production |
| `GATEWAY_UPSTREAM_TIMEOUT` | `10s` | Upstream HTTP client timeout |
| `GATEWAY_MAX_REQUEST_BYTES` | `1048576` | Maximum request and upstream response body size |
| `GATEWAY_AUTH_CODE_TTL` | `5m` | Authorization code lifetime |
| `GATEWAY_ACCESS_TOKEN_TTL` | `15m` | Access JWT lifetime |
| `GATEWAY_REFRESH_TOKEN_TTL` | `720h` (30 days) | Refresh token lifetime |

All durations use Go duration syntax; key material must decode to exactly 32 bytes. Invalid configuration fails startup. Development/test may generate ephemeral signing/KEK material with warnings; staging/production reject missing or default-only values.

## Deploying on Project 1 (`aws-zero-trust-landing-zone-tf`)

The `deploy/terraform/` root stack consumes Project 1 outputs and deploys the gateway into the existing zero-trust VPC without NAT:

| Deploy variable | Project 1 output | Type | Purpose |
| --- | --- | --- | --- |
| `vpc_id` | `vpc_id` | `string` | Target VPC |
| `vpc_cidr_block` | `vpc_cidr_block` | `string` | Egress/DNS rules within VPC |
| `public_subnet_ids` | `public_subnet_ids` | `list(string)` | Public ALB subnets |
| `private_subnet_ids` | `private_subnet_ids` | `list(string)` | Fargate tasks + RDS subnet group + new endpoints |
| `kms_key_arn` | `kms_key_arn` | `string` | RDS, Secrets Manager, CloudWatch Logs, ECR encryption |
| `interface_endpoint_ids` | `interface_endpoint_ids` | `map(string)` | Must contain `ecr.api`, `ecr.dkr`, `sts` (validated) |

Because Project 1 private subnets have no NAT and only S3/STS/ECR endpoints, the deploy stack additionally creates missing `logs`, `secretsmanager`, and `kms` interface endpoints in `private_subnet_ids` (deduplicated against `interface_endpoint_ids`, controlled by `create_missing_interface_endpoints`).

The stack builds:
- Public HTTPS-only ALB (TLS 1.2+ policy) with WAFv2 managed rules and KMS-encrypted access logs in a deployment-owned KMS-protected S3 bucket
- ECS Fargate cluster/service in private subnets (non-root `65532:65532`, read-only root filesystem, KMS-encrypted CloudWatch Logs, Secrets Manager injection, no public IP, ECS Exec disabled)
- Least-privilege execution role (ECR pull scoped to repo, log-stream writes scoped to log group, 3 secret reads scoped to secret ARNs, KMS decrypt via Secrets Manager) and a zero-permission task role
- KMS-encrypted RDS PostgreSQL 16 in private subnets with forced TLS, automated backups, enhanced monitoring, Performance Insights, IAM authentication, and CloudWatch log exports
- ECR repository (immutable tags, scan-on-push, KMS encryption, lifecycle policy) and clean lab teardown flags

Full deployment, image-push, KMS prerequisite, teardown, and local static validation instructions are in [`deploy/terraform/README.md`](deploy/terraform/README.md). **CI never runs `terraform apply`**; it runs `fmt`, `init -backend=false`, `validate`, TFLint, and Checkov only.

## ADR Index

- [ADR-001: OAuth 2.1 with PKCE and Bound Agent Identity](docs/adr/ADR-001-oauth21-pkce-and-bound-agent-identity.md)
- [ADR-002: OAuth 2.1 PKCE and Refresh-Token Rotation](docs/adr/ADR-002-oauth21-pkce-and-refresh-rotation.md)
- [ADR-003: Envelope Encryption and Append-Only Audit Log](docs/adr/ADR-003-envelope-encryption-and-append-only-audit.md)
- [ADR template](docs/adr/000-template.md)

## CI & Security Gates

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs a single required `ci` check with read-only token permissions and full-length commit-SHA action pins:

```text
Gitleaks (v3.0.0)                 -> secret scanning, no PR comments/artifact upload
Go formatting                     -> gofmt -s -l .
go vet ./...                      -> static checks
go test -race -cover ./...        -> unit, contract, race, observability, and real PostgreSQL 16 integration tests (CI service)
golangci-lint v2.16.0             -> gosec, bodyclose, errcheck, govet, staticcheck, ineffassign, unused (0 issues)
govulncheck v1.11.0               -> 0 vulnerabilities
Terraform 1.17.3                  -> fmt -check -recursive, init -backend=false, validate
TFLint v0.66.0                    -> recursive Terraform lint
Checkov 3.4.15                    -> IaC scan, soft-fail disabled; narrow inline skips only
Docker build                      -> distroless image user verified as 65532:65532
```

Local equivalents: `gofmt -s -l .`, `go vet ./...`, `go test -race -cover ./...`, `golangci-lint run ./...`, `govulncheck ./...`, `bash scripts/e2e-demo.sh`, `docker build -t mcp-gateway:ci-test .`, and the Terraform targets `make tf-fmt tf-validate tf-lint tf-checkov`.

## Repository Layout

```text
api/openapi.yaml                    OpenAPI 3.1.0 contract
cmd/gateway/                        Gateway entrypoint and dependency wiring
cmd/dev-upstream/                   Loopback mock MCP upstream for local demos
configs/policy.example.json         Valid example policy document
deploy/terraform/                   ECS Fargate + RDS + ALB/WAF + Secrets/KMS stack
docs/adr/                           Architecture Decision Records (ADR-001/002/003)
internal/audit/                     Encrypted append-only audit recorder
internal/config/                    Environment config and validation
internal/contract/                  OpenAPI and policy schema contract tests
internal/crypto/envelope/           AES-256-GCM envelope encryption + KeyWrapper
internal/guardrails/                JSON-RPC validation, rate limiting, PII redaction
internal/oauth/                     OAuth 2.1 service, Ed25519 JWT, HTTP handlers
internal/observability/             OpenTelemetry tracing, Prometheus metrics, slog correlation, HTTP middleware
internal/policy/                    Policy loader, RBAC/ABAC engine, auth middleware
internal/problem/                   RFC 9457 Problem Details writer
internal/server/                    HTTP server, MCP proxy, metrics listener, graceful shutdown
internal/store/                     Store interface; memory and PostgreSQL implementations
migrations/                         Embedded PostgreSQL up/down migrations
scripts/e2e-demo.sh                 Automated local end-to-end curl demo
schemas/                            Embedded Draft 2020-12 policy schema
```

## Known Limitations & Next Steps

- Client provisioning is operator-managed (`oauth_clients`); dynamic registration/consent UI is future work.
- The local `AESGCMKeyWrapper` is for dev/CI; Project 3 can implement `KeyWrapper` with AWS KMS using `event_id`/`agent_id` encryption context and a multi-key rotation ring.
- Rotation Lambdas for Secrets Manager are intentionally documented lab skips; production should rotate signing/DB secrets with coordinated redeploys.
- The single-region ALB log bucket intentionally omits cross-region replication/self-logging (documented Checkov skips); add those controls for production.
- `terraform` commands in CI are static validation only; deployment is a manual, approval-gated operator action.

## License

Licensed under the [Apache License 2.0](LICENSE).
