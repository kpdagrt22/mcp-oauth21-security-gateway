#!/usr/bin/env bash
# End-to-end local demo: OAuth 2.1 + PKCE, MCP tools/call, refresh rotation,
# reuse-triggered family revocation, and isolated Prometheus metrics.
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

GATEWAY_ADDR="${E2E_GATEWAY_ADDR:-127.0.0.1:18080}"
METRICS_ADDR="${E2E_METRICS_ADDR:-127.0.0.1:19090}"
UPSTREAM_ADDR="${E2E_UPSTREAM_ADDR:-127.0.0.1:19000}"
POSTGRES_PORT=5432
EXTERNAL_POSTGRES="${E2E_EXTERNAL_POSTGRES:-0}"
POSTGRES_HOST="${E2E_POSTGRES_HOST:-127.0.0.1}"
BASE_URL="http://${GATEWAY_ADDR}"
METRICS_URL="http://${METRICS_ADDR}"
AUDIENCE="${BASE_URL}/mcp"
REDIRECT_URI="${BASE_URL}/callback"
DB_URL="postgres://mcp_gateway_dev:localdevpassword@${POSTGRES_HOST}:${POSTGRES_PORT}/mcp_gateway_dev?sslmode=disable"
GO_BIN="${GO:-go}"
GATEWAY_BIN="${GATEWAY_BIN:-}"
DEV_UPSTREAM_BIN="${DEV_UPSTREAM_BIN:-}"

WORK_DIR="$(mktemp -d)"
GATEWAY_PID=""
UPSTREAM_PID=""

cleanup() {
  local exit_code=$?
  trap - EXIT
  set +e
  if [ -n "$GATEWAY_PID" ]; then
    kill "$GATEWAY_PID" 2>/dev/null
    wait "$GATEWAY_PID" 2>/dev/null
  fi
  if [ -n "$UPSTREAM_PID" ]; then
    kill "$UPSTREAM_PID" 2>/dev/null
    wait "$UPSTREAM_PID" 2>/dev/null
  fi
  if [ "$EXTERNAL_POSTGRES" != "1" ]; then
    docker compose down -v >/dev/null 2>&1
  fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

fail() {
  echo "e2e_demo=FAIL: $*" >&2
  if [ -f "$WORK_DIR/gateway.log" ]; then
    echo "--- gateway log tail ---" >&2
    tail -n 25 "$WORK_DIR/gateway.log" >&2
  fi
  if [ -f "$WORK_DIR/upstream.log" ]; then
    echo "--- dev upstream log tail ---" >&2
    tail -n 15 "$WORK_DIR/upstream.log" >&2
  fi
  exit 1
}

command -v openssl >/dev/null 2>&1 || fail "openssl is required to generate ephemeral demo key material"
command -v curl >/dev/null 2>&1 || fail "curl is required"
if [ "$EXTERNAL_POSTGRES" = "1" ]; then
  command -v psql >/dev/null 2>&1 || fail "psql is required when E2E_EXTERNAL_POSTGRES=1"
else
  command -v docker >/dev/null 2>&1 || fail "docker is required"
fi

# Generate ephemeral local signing/KEK material at runtime; never commit or print it.
generate_key() {
  openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' | tr -d '\r\n'
}

# bcrypt hash of the local-only password used in step 1.
APPROVERS='[{"username":"alice","password_hash":"$2y$10$eqUh5VVC9ZKx0uo9TaTnpu4mqu/z5v6XTjn7RE6NHJNMQf28MTM9u","agents":["support-triage"]}]'
JWT_PRIVATE_KEY="$(generate_key)"
TRACE_KEK="$(generate_key)"
CODE_VERIFIER="$(generate_key)"
CODE_CHALLENGE="$(printf '%s' "$CODE_VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')"

if [ -z "$GATEWAY_BIN" ]; then
  echo "Building local gateway binary..."
  "$GO_BIN" build -o "$WORK_DIR/gateway" ./cmd/gateway || fail "go build ./cmd/gateway failed"
  GATEWAY_BIN="$WORK_DIR/gateway"
fi
if [ -z "$DEV_UPSTREAM_BIN" ]; then
  echo "Building local development upstream binary..."
  "$GO_BIN" build -o "$WORK_DIR/dev-upstream" ./cmd/dev-upstream || fail "go build ./cmd/dev-upstream failed"
  DEV_UPSTREAM_BIN="$WORK_DIR/dev-upstream"
fi

if [ "$EXTERNAL_POSTGRES" = "1" ]; then
  echo "Using external PostgreSQL host ${POSTGRES_HOST}..."
else
  echo "Starting PostgreSQL 16 via Docker Compose..."
  docker compose up -d --wait postgres >/dev/null || fail "docker compose up postgres failed"
fi

DEV_UPSTREAM_ADDR="$UPSTREAM_ADDR" "$DEV_UPSTREAM_BIN" >"$WORK_DIR/upstream.log" 2>&1 &
UPSTREAM_PID=$!

GATEWAY_ENV=development \
GATEWAY_HTTP_ADDR="$GATEWAY_ADDR" \
GATEWAY_METRICS_ADDR="$METRICS_ADDR" \
GATEWAY_DATABASE_URL="$DB_URL" \
GATEWAY_OAUTH_ISSUER="$BASE_URL" \
GATEWAY_AUDIENCE="$AUDIENCE" \
GATEWAY_UPSTREAM_MCP_URL="http://${UPSTREAM_ADDR}/mcp" \
GATEWAY_POLICY_PATH="$ROOT_DIR/configs/policy.example.json" \
GATEWAY_JWT_PRIVATE_KEY="$JWT_PRIVATE_KEY" \
GATEWAY_TRACE_KEK="$TRACE_KEK" \
GATEWAY_TRACE_KEY_ID="local-e2e-demo" \
GATEWAY_APPROVERS="$APPROVERS" \
OTEL_EXPORTER_OTLP_ENDPOINT="" \
"$GATEWAY_BIN" >"$WORK_DIR/gateway.log" 2>&1 &
GATEWAY_PID=$!

wait_for_url() {
  local url="$1"
  for _ in $(seq 1 60); do
    if curl -fsS "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

wait_for_url "${BASE_URL}/healthz" || fail "gateway /healthz did not become ready"
wait_for_url "http://${UPSTREAM_ADDR}/healthz" || fail "dev upstream did not become ready"

CLIENT_SQL="$(cat <<SQL
INSERT INTO oauth_clients (client_id, client_name, agent_id, redirect_uris, allowed_audiences, allowed_scopes, enabled)
VALUES (
  'support-triage-client',
  'E2E demo client',
  'support-triage',
  ARRAY['${REDIRECT_URI}'],
  ARRAY['${AUDIENCE}'],
  ARRAY['mcp:tools:read', 'mcp:tools:call'],
  true
)
ON CONFLICT (client_id) DO UPDATE SET
  redirect_uris = EXCLUDED.redirect_uris,
  allowed_audiences = EXCLUDED.allowed_audiences,
  allowed_scopes = EXCLUDED.allowed_scopes,
  enabled = true;
SQL
)"
if [ "$EXTERNAL_POSTGRES" = "1" ]; then
  printf '%s\n' "$CLIENT_SQL" | psql "$DB_URL" -v ON_ERROR_STOP=1 >/dev/null || fail "failed to register demo OAuth client"
else
  printf '%s\n' "$CLIENT_SQL" | docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -U mcp_gateway_dev -d mcp_gateway_dev >/dev/null || fail "failed to register demo OAuth client"
fi

json_string_field() {
  printf '%s' "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p"
}

echo "1) OAuth 2.1 authorize (PKCE S256): approver signs in -> 303 with single-use code"
AUTH_HEADERS="$WORK_DIR/auth.headers"
curl -sS -D "$AUTH_HEADERS" -o /dev/null -X POST "${BASE_URL}/oauth/authorize" \
  --data-urlencode "username=alice" \
  --data-urlencode "password=local-dev-only" \
  --data-urlencode "decision=approve" \
  --data-urlencode "response_type=code" \
  --data-urlencode "client_id=support-triage-client" \
  --data-urlencode "redirect_uri=${REDIRECT_URI}" \
  --data-urlencode "scope=mcp:tools:read mcp:tools:call" \
  --data-urlencode "state=demo-state" \
  --data-urlencode "code_challenge=${CODE_CHALLENGE}" \
  --data-urlencode "code_challenge_method=S256" \
  --data-urlencode "resource=${AUDIENCE}" || fail "authorize request failed"
LOCATION="$(grep -i '^location:' "$AUTH_HEADERS" | head -n 1 | sed 's/^[^:]*:[[:space:]]*//' | tr -d '\r')"
[ -n "$LOCATION" ] || fail "authorize response did not include Location"
case "$LOCATION" in
  "${REDIRECT_URI}"*) ;;
  *) fail "authorize redirect did not use the registered redirect URI" ;;
esac
CODE="$(printf '%s' "$LOCATION" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')"
[ -n "$CODE" ] || fail "authorize redirect did not include code"

echo "2) Token exchange (authorization_code + PKCE verifier)"
TOKEN_JSON="$(curl -fsS -X POST "${BASE_URL}/oauth/token" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "grant_type=authorization_code" \
  --data-urlencode "code=${CODE}" \
  --data-urlencode "redirect_uri=${REDIRECT_URI}" \
  --data-urlencode "client_id=support-triage-client" \
  --data-urlencode "code_verifier=${CODE_VERIFIER}" \
  --data-urlencode "resource=${AUDIENCE}")" || fail "token exchange failed"
ACCESS_TOKEN="$(json_string_field "$TOKEN_JSON" access_token)"
REFRESH_TOKEN="$(json_string_field "$TOKEN_JSON" refresh_token)"
[ -n "$ACCESS_TOKEN" ] && [ -n "$REFRESH_TOKEN" ] || fail "token response missing access_token or refresh_token"

echo "3) MCP tools/call through policy, guardrails, audit, and upstream proxy"
MCP_JSON="$(curl -fsS -X POST "${BASE_URL}/mcp" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  -H 'Content-Type: application/json' \
  -H 'traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01' \
  --data '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tickets.read","arguments":{"tenant":"acme-dev","customer":{"email":"alice@example.com"}}}}')" || fail "MCP tools/call failed"
printf '%s' "$MCP_JSON" | grep -q '"result"' || fail "MCP tools/call did not return a JSON-RPC result"

echo "4) Refresh-token rotation"
REFRESH_JSON="$(curl -fsS -X POST "${BASE_URL}/oauth/token" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "grant_type=refresh_token" \
  --data-urlencode "refresh_token=${REFRESH_TOKEN}" \
  --data-urlencode "client_id=support-triage-client")" || fail "refresh rotation failed"
NEW_ACCESS_TOKEN="$(json_string_field "$REFRESH_JSON" access_token)"
NEW_REFRESH_TOKEN="$(json_string_field "$REFRESH_JSON" refresh_token)"
[ -n "$NEW_ACCESS_TOKEN" ] && [ -n "$NEW_REFRESH_TOKEN" ] || fail "refresh response missing tokens"
[ "$NEW_REFRESH_TOKEN" != "$REFRESH_TOKEN" ] || fail "refresh token was not rotated"

echo "5) Reusing the rotated refresh token revokes the entire family"
REUSE_BODY="$WORK_DIR/reuse.json"
REUSE_STATUS="$(curl -sS -o "$REUSE_BODY" -w '%{http_code}' -X POST "${BASE_URL}/oauth/token" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "grant_type=refresh_token" \
  --data-urlencode "refresh_token=${REFRESH_TOKEN}" \
  --data-urlencode "client_id=support-triage-client")"
[ "$REUSE_STATUS" = "400" ] || fail "refresh reuse returned HTTP ${REUSE_STATUS}, expected 400"
grep -q 'invalid_grant' "$REUSE_BODY" || fail "refresh reuse response did not contain invalid_grant"

REVOKED_BODY="$WORK_DIR/revoked.json"
REVOKED_STATUS="$(curl -sS -o "$REVOKED_BODY" -w '%{http_code}' -X POST "${BASE_URL}/mcp" \
  -H "Authorization: Bearer ${NEW_ACCESS_TOKEN}" \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":2,"method":"ping"}')"
[ "$REVOKED_STATUS" = "401" ] || fail "access token after family revocation returned HTTP ${REVOKED_STATUS}, expected 401"

echo "6) Explicit revocation endpoint remains idempotent"
REVOKE_STATUS="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "${BASE_URL}/oauth/revoke" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "token=${NEW_REFRESH_TOKEN}" \
  --data-urlencode "client_id=support-triage-client")"
[ "$REVOKE_STATUS" = "200" ] || fail "revoke endpoint returned HTTP ${REVOKE_STATUS}, expected 200"

echo "7) Metrics isolation and required series"
PUBLIC_METRICS_STATUS="$(curl -sS -o /dev/null -w '%{http_code}' "${BASE_URL}/metrics")"
[ "$PUBLIC_METRICS_STATUS" = "404" ] || fail "public /metrics returned HTTP ${PUBLIC_METRICS_STATUS}, expected 404"
METRICS_BODY="$(curl -fsS "${METRICS_URL}/metrics")" || fail "internal metrics listener was not reachable"
for series in \
  'gateway_oauth_events_total{event="authorize"} 1' \
  'gateway_oauth_events_total{event="token_issued"} 1' \
  'gateway_oauth_events_total{event="refresh_rotated"} 1' \
  'gateway_oauth_events_total{event="refresh_reuse_detected"} 1' \
  'gateway_oauth_events_total{event="rejected"} 1' \
  'gateway_mcp_decisions_total{decision="allow",server=""} 1' \
  'gateway_mcp_decisions_total{decision="deny",server=""} 1' \
  'gateway_audit_operations_total{operation="persist",outcome="success"}'; do
  printf '%s\n' "$METRICS_BODY" | grep -Fq "$series" || fail "metrics missing series: $series"
done
printf '%s' "$METRICS_BODY" | grep -Fq 'gateway_http_requests_total' || fail "metrics missing HTTP request counter"
printf '%s' "$METRICS_BODY" | grep -Fq 'gateway_audit_operations_total{operation="encrypt",outcome="success"}' || fail "metrics missing audit encryption counter"

echo "e2e_demo=PASS"
echo "authorize=303_code_issued"
echo "token_exchange=200_tokens_issued"
echo "mcp_tools_call=200_allowed_and_audited"
echo "refresh_rotation=200_new_refresh_token"
echo "refresh_reuse=400_invalid_grant_family_revoked"
echo "mcp_after_family_revocation=401"
echo "revoke=200"
echo "public_metrics=${PUBLIC_METRICS_STATUS}_expected_404"
echo "internal_metrics=200_required_series_present"
