# Development

For a first look, run the one-command demo in the [README](../README.md#try-it). This page is for working on the gateway itself.

## Local Quickstart & End-to-End `curl` Demo

Requirements: Go `1.27.5`, Docker with Compose v2, `curl`, `openssl`, and GNU Make (optional).

### Fast automated demo

```bash
bash scripts/e2e-demo.sh
```

The script generates ephemeral signing/KEK material at runtime (never hard-coded), builds the local gateway and loopback mock MCP upstream, starts PostgreSQL 16 via Docker Compose, registers the demo OAuth client, and exercises through `curl`:

1. `POST /oauth/authorize` with PKCE `S256` and an approver's sign-in → `303` code
2. `POST /oauth/token` with code verifier → access JWT + refresh token
3. `POST /mcp` `tools/call` → policy, guardrails, audit, upstream proxy
4. `POST /oauth/token` refresh → rotated refresh token
5. Replay old refresh token → `400 invalid_grant`, entire family revoked, next MCP call with the new access token → `401`
6. `POST /oauth/revoke` → `200` idempotent
7. Public `/metrics` → `404`; internal `:19090/metrics` → `200` with expected series

Expected final lines:

```text
e2e_demo=PASS
authorize=303_code_issued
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
# Approver "alice" with the password "local-dev-only".
export GATEWAY_APPROVERS='[{"username":"alice","password_hash":"$2y$10$eqUh5VVC9ZKx0uo9TaTnpu4mqu/z5v6XTjn7RE6NHJNMQf28MTM9u","agents":["support-triage"]}]'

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

# 2) Approve as alice (do not follow redirects; capture Location code).
#    In a browser, open the same URL with GET to see the approval page.
curl -sS -D - -o /dev/null -X POST 'http://127.0.0.1:18080/oauth/authorize' \
  --data-urlencode 'username=alice' \
  --data-urlencode 'password=local-dev-only' \
  --data-urlencode 'decision=approve' \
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

The `cmd/dev-upstream` server is a loopback-only development mock; for a real MCP server set `GATEWAY_UPSTREAM_MCP_URL` to its HTTPS endpoint. To use a ready-made client instead of `curl`, see [Connect an MCP client](connect-a-client.md). The example policy (`configs/policy.example.json`) permits `tickets.read` for `support-triage` when `agent.attributes.tenant == arguments.tenant`, with argument redaction and rate limiting.

## Company login with a real Keycloak

The tests in `internal/oauth/company_test.go` use a small stand-in for an identity provider. This one clicks through a real Keycloak, as CI does:

```bash
docker run -d --name keycloak -p 127.0.0.1:18081:8080 \
  -v "$PWD/internal/oauth/testdata/keycloak-realm.json:/opt/keycloak/data/import/realm.json:ro" \
  quay.io/keycloak/keycloak:26.8.4 start-dev --import-realm
GATEWAY_TEST_KEYCLOAK_URL=http://127.0.0.1:18081 go test -run TestKeycloak -v ./internal/oauth
docker rm -f keycloak
```

## CI & Security Gates

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs with read-only token permissions and full-length commit-SHA action pins. The `ci` job is required:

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
README demo                       -> docker compose -f demo/compose.yaml up --build --exit-code-from demo
Guide for the first two weeks     -> scripts/test-guide.py runs its commands in order
Upgrade                           -> scripts/test-upgrade.py runs the last release and this version with one database
```

The `speed` job runs the [load test](performance.md) and fails if a call takes much longer than with the last release.

The `chart` job runs `scripts/test-chart.sh`, which installs the Helm chart in a kind cluster and runs the README demo against it.

[`codeql.yml`](../.github/workflows/codeql.yml) searches the code for security problems, and [`scorecard.yml`](../.github/workflows/scorecard.yml) rates how the repository protects itself. Both write what they find into the Security tab. [`fuzz.yml`](../.github/workflows/fuzz.yml) runs each fuzz test for 20 seconds, and once a week for 15 minutes.

Local equivalents: `gofmt -s -l .`, `go vet ./...`, `go test -race -cover ./...`, `golangci-lint run ./...`, `govulncheck ./...`, `bash scripts/e2e-demo.sh`, `python3 scripts/test-guide.py`, `python3 scripts/test-upgrade.py`, `docker build -t mcp-gateway:ci-test .`, and the Terraform targets `make tf-fmt tf-validate tf-lint tf-checkov`.

## Repository Layout

```text
api/openapi.yaml                    OpenAPI 3.1.0 contract
cmd/gateway/                        Gateway entrypoint and dependency wiring
cmd/dev-upstream/                   Mock MCP upstream for local demos
cmd/demo/                           Walkthrough client behind the README demo
cmd/loadtest/                       Measures what the gateway costs
configs/policy.example.json         Valid example policy document
demo/                               Compose file and image for the README demo
deploy/helm/                        Helm chart and its test files
deploy/terraform/                   ECS Fargate + RDS + ALB/WAF + Secrets/KMS stack
docs/adr/                           Architecture decision records
internal/audit/                     Encrypted append-only audit recorder
internal/config/                    Environment config and validation
internal/contract/                  OpenAPI and policy schema contract tests
internal/crypto/envelope/           AES-256-GCM envelope encryption + KeyWrapper
internal/devagent/                  The agent of the demo and the load test
internal/guardrails/                JSON-RPC validation, rate limiting, PII redaction
internal/oauth/                     OAuth 2.1 service, Ed25519 JWT, HTTP handlers
internal/observability/             OpenTelemetry tracing, Prometheus metrics, slog correlation, HTTP middleware
internal/policy/                    Policy loader, RBAC/ABAC engine, auth middleware
internal/problem/                   RFC 9457 Problem Details writer
internal/server/                    HTTP server, MCP proxy, metrics listener, graceful shutdown
internal/store/                     Store interface; memory and PostgreSQL implementations
internal/tools/                     Approved tool definitions, and the client that asks the MCP server for its tools
loadtest/                           Compose file of the load test
migrations/                         Embedded PostgreSQL up/down migrations
scripts/agent.py                    The agent of the two Python tests
scripts/e2e-demo.sh                 Automated local end-to-end curl demo
scripts/fuzz.sh                     Runs each fuzz test for the time that you give it
scripts/build-release.sh            Builds the archives of a release and the list of their components
scripts/rebuild-release.sh          Builds a released binary again and compares it
scripts/test-chart.sh               Installs the Helm chart in a kind cluster and tests it
scripts/test-guide.py               Runs the commands of docs/first-two-weeks.md in order
scripts/test-upgrade.py             Upgrades from the last release while agents work, and goes back
schemas/                            Embedded Draft 2020-12 policy schema
```

## Releasing

1. Add a `## <version>` section to [`CHANGELOG.md`](../CHANGELOG.md). It becomes the release notes. Update the image tag in the README and in `examples/*/compose.yaml`. After the release, do the same in `loadtest/compose.yaml`, which tells the load test and the upgrade test what the last release is.
2. After CI passes on `main`, tag that commit: `git tag -a v0.1.0 -m v0.1.0 && git push origin v0.1.0`.
3. [`release.yml`](../.github/workflows/release.yml) pushes the image and the Helm chart and signs everything, checks it as [described for users](check-a-release.md), and creates a **draft** release with the binaries. Read the draft, then publish it.
