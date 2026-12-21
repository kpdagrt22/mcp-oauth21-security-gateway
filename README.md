# MCP OAuth 2.1 Security Gateway

A clean-room, production-grade Go security gateway for Model Context Protocol (MCP) servers. It implements OAuth 2.1 authorization with mandatory PKCE `S256`, rotating refresh-token families, bound agent identities, deny-by-default tool policy with explicit-deny-overrides-allow RBAC/ABAC evaluation, request/response guardrails, and encrypted append-only audit trails.

> **Status:** PR #2 (`feat/oauth21-policy-guardrails-audit`) implements OAuth 2.1 endpoints, Ed25519 bearer JWTs, policy enforcement, guardrails, PostgreSQL 16 persistence/migrations, envelope-encrypted audit traces, and an MCP reverse proxy with a default-deny JSON-RPC method allowlist. See [`docs/adr/ADR-001-oauth21-pkce-and-bound-agent-identity.md`](docs/adr/ADR-001-oauth21-pkce-and-bound-agent-identity.md) for architecture decisions.

## Security Model

- **OAuth 2.1 authorization code + PKCE:** only `S256` is accepted; `plain`, missing PKCE, implicit, and resource-owner-password flows are rejected.
- **Strict binding:** clients are registered in `oauth_clients` with exact `redirect_uris`, `allowed_audiences`, and `allowed_scopes`, and are bound to one policy agent (`agent_id`). Authorization requires an explicit `resource` matching the configured gateway audience and client allow-list.
- **Hashed single-use secrets:** authorization codes and refresh tokens are opaque 256-bit random values stored only as SHA-256 hashes. Access tokens are short-lived Ed25519 (EdDSA) JWTs with `iss`, `sub`, `aud`, `exp`, `iat`, `jti`, `scope`, `agent_id`, `sid` (refresh-token family), and `client_id`.
- **Automatic family revocation:** replay of a consumed authorization code or reuse of a rotated/revoked refresh token revokes the entire token family, records a security audit event, and returns `invalid_grant`.
- **Bound-agent middleware:** `/mcp` requires a valid Bearer JWT whose issuer, audience, expiry, signature, agent ID, subject (`agent:<id>`), token scopes, and active refresh-token family all match policy.
- **Default-deny MCP methods:** only `initialize`, `notifications/initialized`, `ping`, and `tools/list` are allowlisted as lifecycle/discovery methods. `tools/call` is evaluated by policy. Any other method is rejected with `403` and audited.
- **Policy engine:** tool calls require configured OAuth scopes and are evaluated against all matching RBAC/ABAC rules. Any matching `deny` overrides `allow`; no matching allow denies. Agents, subjects, and per-tool rule IDs are validated for uniqueness at load time against the embedded Draft 2020-12 schema.
- **Guardrails:** bounded request bodies (`http.MaxBytesReader`), strict JSON-RPC 2.0 request/response validation, per-agent or per-tool token-bucket rate limits (`429` + `Retry-After`), and PII/secret redaction of trace copies before encryption/logging. Forwarded tool payloads are not mutated.
- **Encrypted append-only audit:** each audit record uses a random 256-bit DEK with AES-256-GCM, a random 12-byte nonce, and AAD bound to `event_id` + `agent_id`. The DEK is wrapped by a pluggable `KeyWrapper` (local AES-256-GCM KEK for dev/CI; AWS KMS-ready for Project 3). `audit_events` has no plaintext trace column and a PostgreSQL trigger rejects `UPDATE`, `DELETE`, and `TRUNCATE` with `audit_events is append-only`.
- **Hardened transport and image:** upstream HTTPS calls enforce TLS 1.2+ via `http.Transport.TLSClientConfig.MinVersion` (plain `http://` remains available for local `httptest`/dev upstreams), redirects are not followed, and the client `Authorization` header is never forwarded upstream. The runtime container is static, non-root distroless (`65532:65532`) with no shell.
- **Default errors:** HTTP failures use RFC 9457 Problem Details (`application/problem+json`) with a machine-readable `error` extension and never echo tokens, codes, or unredacted arguments.

Report vulnerabilities privately per [`SECURITY.md`](SECURITY.md).

## API

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/.well-known/oauth-authorization-server` | OAuth authorization server metadata (`S256` only, public clients) |
| `GET`, `POST` | `/oauth/authorize` | Validate client, exact redirect URI, PKCE `S256`, resource/audience, and scopes; return `302` with single-use code |
| `POST` | `/oauth/token` | `authorization_code` exchange and rotating `refresh_token` grants |
| `POST` | `/oauth/revoke` | Idempotent revocation of a refresh-token family (also accepts a valid access token to locate its family) |
| `POST` | `/mcp` | Bearer-authenticated, method-allowlisted, policy-enforced MCP JSON-RPC 2.0 proxy |
| `GET` | `/healthz` | Liveness probe |
| `GET` | `/readyz` | Readiness probe (checks store connectivity) |

[`api/openapi.yaml`](api/openapi.yaml) is the OpenAPI 3.1.0 contract. `GET /metrics` is retained in the contract for future observability work but is not implemented in this milestone. Clients are provisioned in `oauth_clients` (or via `Store.CreateClient` for tests/in-memory mode); dynamic client registration and a user login/consent UI are intentionally out of scope.

An executable example policy lives in [`configs/policy.example.json`](configs/policy.example.json). Contract tests validate OpenAPI structure, local references, and policy schema behavior.

## Requirements

- Go `1.27.5` (see `go.mod`)
- Docker with Compose v2 for container builds and local PostgreSQL 16
- GNU Make (optional convenience targets)
- A C compiler for `go test -race` on Linux/macOS; on Windows without `gcc`, run tests in the Go container as shown below

## Local Development

Run all tests (unit, contract, and non-DB integration packages):

```sh
go test -race -cover ./...
```

On Windows without `gcc`, use the pinned Go container:

```sh
docker run --rm -v "$PWD:/src" -w /src golang:1.27.5-bookworm go test -race -cover ./...
```

### PostgreSQL 16 Integration Tests

[`docker-compose.yml`](docker-compose.yml) provides a test/development-only PostgreSQL 16 service bound strictly to `127.0.0.1:5432`. Default credentials (`mcp_gateway_dev` / `localdevpassword`) are clearly non-secret local-development placeholders and must never be reused in a deployed environment.

Native local flow:

```sh
docker compose up -d --wait postgres
GATEWAY_TEST_DATABASE_URL='postgres://mcp_gateway_dev:localdevpassword@127.0.0.1:5432/mcp_gateway_dev?sslmode=disable' \
  go test -race -v ./internal/store/postgres/...
docker compose down -v
```

When running tests inside Docker on Windows, attach the test container to the Compose network and use host `postgres` in the DSN:

```sh
docker run --rm --network mcp-oauth21-security-gateway_default \
  -e 'GATEWAY_TEST_DATABASE_URL=postgres://mcp_gateway_dev:localdevpassword@postgres:5432/mcp_gateway_dev?sslmode=disable' \
  -v "$PWD:/src" -w /src golang:1.27.5-bookworm \
  go test -race -v ./internal/store/postgres/...
docker compose down -v
```

The integration test is skipped when `GATEWAY_TEST_DATABASE_URL` is unset. When set, it proves migrations up/down, store operations, encrypted audit insert/fetch/decrypt round-trip, wrong-AAD/tamper rejection, and PostgreSQL trigger rejection of `UPDATE`, `DELETE`, and `TRUNCATE` on `audit_events`.

### Run Locally

```sh
go build -trimpath -o bin/gateway ./cmd/gateway
GATEWAY_ENV=development \
GATEWAY_HTTP_ADDR=127.0.0.1:8080 \
GATEWAY_TRACE_KEY_ID=local-dev-v1 \
./bin/gateway
```

Development/test modes generate ephemeral Ed25519 signing and trace KEK material when `GATEWAY_JWT_PRIVATE_KEY` / `GATEWAY_TRACE_KEK` are not set. Staging and production reject ephemeral or missing secret material. The default policy path is `configs/policy.example.json`.

### Container Build

```sh
docker build -t mcp-gateway:local .
docker image inspect mcp-gateway:local --format '{{.Config.User}}'
```

The image includes the gateway binary and `/app/configs/policy.example.json` as a default development policy.

## Configuration

| Environment variable | Default | Description |
| --- | --- | --- |
| `GATEWAY_HTTP_ADDR` | `:8080` | HTTP listen address (`host:port`, port `1`-`65535`) |
| `GATEWAY_ENV` | `development` | `development`, `test`, `staging`, or `production` |
| `GATEWAY_SHUTDOWN_TIMEOUT` | `10s` | Graceful shutdown deadline |
| `GATEWAY_HTTP_READ_HEADER_TIMEOUT` | `5s` | Maximum time to read request headers |
| `GATEWAY_HTTP_READ_TIMEOUT` | `15s` | Maximum time to read the full request |
| `GATEWAY_HTTP_WRITE_TIMEOUT` | `15s` | Maximum time to write the response |
| `GATEWAY_HTTP_IDLE_TIMEOUT` | `60s` | Maximum idle keep-alive time |
| `GATEWAY_DATABASE_URL` | `""` (in-memory store) | PostgreSQL DSN; required in staging/production. Startup applies pending migrations. |
| `GATEWAY_POLICY_PATH` | `configs/policy.example.json` | Policy file validated against the embedded schema at startup |
| `GATEWAY_OAUTH_ISSUER` | `http://localhost:8080` | OAuth issuer URL and JWT `iss`; must be set explicitly in staging/production |
| `GATEWAY_AUDIENCE` | `http://localhost:8080/mcp` | Expected `resource`/JWT `aud`; must be set explicitly in staging/production |
| `GATEWAY_JWT_PRIVATE_KEY` | `""` | Unpadded base64url 32-byte Ed25519 seed; required in staging/production |
| `GATEWAY_TRACE_KEK` | `""` | Unpadded base64url 32-byte AES-256 KEK; required in staging/production |
| `GATEWAY_TRACE_KEY_ID` | `local-dev-v1` | Key identifier stored with encrypted audit records |
| `GATEWAY_UPSTREAM_MCP_URL` | `""` | Upstream MCP HTTP(S) endpoint; `/mcp` returns `503` if unset; required in staging/production |
| `GATEWAY_UPSTREAM_TIMEOUT` | `10s` | Upstream request timeout |
| `GATEWAY_MAX_REQUEST_BYTES` | `1048576` | Maximum request and upstream response body size |
| `GATEWAY_AUTH_CODE_TTL` | `5m` | Authorization-code lifetime |
| `GATEWAY_ACCESS_TOKEN_TTL` | `15m` | Access JWT lifetime |
| `GATEWAY_REFRESH_TOKEN_TTL` | `720h` (30 days) | Refresh-token lifetime; rotation issues a fresh token |

All durations use Go duration syntax; key material must decode to exactly 32 bytes. Invalid configuration fails startup.

## Database and Audit

- `migrations/0001_initial_schema.up.sql` and `.down.sql` are embedded into the binary and applied with an advisory lock.
- Tables: `oauth_clients`, `oauth_auth_codes`, `oauth_refresh_tokens`, and `audit_events` (plus `schema_migrations`).
- `oauth_auth_codes` and `oauth_refresh_tokens` store only 32-byte SHA-256 hashes. `audit_events` stores only `event_id`, `agent_id`, `event_type`, `occurred_at`, `key_id`, `wrapped_dek`, `nonce`, and `ciphertext`.
- A `BEFORE UPDATE OR DELETE` trigger and `BEFORE TRUNCATE` trigger raise `audit_events is append-only`.
- `KeyWrapper` in `internal/crypto/envelope` is the KMS integration point; the local AES-256-GCM KEK wrapper is for local/CI and AWS KMS can implement the same interface with `event_id`/`agent_id` encryption context in Project 3.

## Make Targets

| Target | Command |
| --- | --- |
| `make fmt` | `gofmt -s -w .` |
| `make vet` | `go vet ./...` |
| `make lint` | `golangci-lint run ./...` |
| `make vuln` | `govulncheck ./...` |
| `make test` | `go test -cover ./...` |
| `make test-race` | `go test -race -cover ./...` |
| `make test-integration` | `go test -race -v ./internal/store/postgres/...` (requires `GATEWAY_TEST_DATABASE_URL`) |
| `make build` | Build stripped binary at `bin/gateway` |
| `make docker-build` | Build `mcp-gateway:local` |
| `make validate-contracts` | Run contract tests verbosely |

## Continuous Integration

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs one required `ci` check with read-only token permissions and SHA-pinned actions. A `postgres:16-alpine` service is attached to the job and `GATEWAY_TEST_DATABASE_URL` is set for tests so the real PostgreSQL integration test runs in CI. Steps cover Gitleaks, `gofmt -s`, `go vet`, `go test -race -cover`, `golangci-lint` (`gosec`, `bodyclose`, `errcheck`, `govet`, `staticcheck`, `ineffassign`, `unused`), `govulncheck`, and a Docker build verifying the non-root user.

## Repository Layout

```text
api/openapi.yaml                    OpenAPI 3.1.0 contract
cmd/gateway/                        Gateway entrypoint and dependency wiring
configs/policy.example.json         Valid example policy document
docs/adr/                           Architecture Decision Records
internal/audit/                     Encrypted append-only audit recorder
internal/config/                    Environment config and validation
internal/contract/                  OpenAPI and policy schema contract tests
internal/crypto/envelope/           AES-256-GCM envelope encryption + KeyWrapper
internal/guardrails/                JSON-RPC validation, rate limiting, PII redaction
internal/oauth/                     OAuth 2.1 service, Ed25519 JWT, HTTP handlers
internal/policy/                    Policy loader, RBAC/ABAC engine, auth middleware
internal/problem/                   RFC 9457 Problem Details writer
internal/server/                    HTTP server, MCP proxy, graceful shutdown
internal/store/                     Store interface; memory and PostgreSQL implementations
migrations/                         Embedded PostgreSQL up/down migrations
schemas/                            Embedded Draft 2020-12 policy schema
```

## License

Licensed under the [Apache License 2.0](LICENSE).
