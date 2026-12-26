# ADR-002: OAuth 2.1 PKCE and Refresh-Token Rotation

- **Status:** Accepted
- **Date:** 2026-12-21
- **Deciders:** @kpdagrt22
- **Technical story:** Mega-PR #2 (`feat/oauth21-policy-guardrails-audit`), implemented on `main`
- **Supersedes:** N/A

## Context

The gateway issues bearer access tokens to autonomous bot/agent clients that invoke MCP tools with real side effects. Those clients are typically public or semi-trusted processes that cannot safely hold a static client secret, and a stolen token must not remain useful indefinitely. The OAuth 2.1 security model therefore requires the authorization-code flow with PKCE, forbids implicit and resource-owner-password grants, and expects refresh-token rotation with replay detection for long-lived sessions.

At the same time, the gateway must bind every token to one declared policy agent, one target audience, and one refresh-token family so that token replay can be contained immediately. The contract in `api/openapi.yaml` and the checks in `internal/contract/contract_test.go` freeze the HTTP surface; the implementation must satisfy those contracts without introducing a heavy authentication framework.

## Decision Drivers

- Public agent clients cannot keep client secrets; PKCE `S256` is the only acceptable proof of possession for the authorization code.
- OAuth 2.1 and RFC 8707 require explicit audience/resource binding to prevent token substitution across MCP servers.
- Refresh tokens must be stored as hashes and rotated on every exchange; reuse of a rotated or revoked token must trigger family-wide revocation.
- Access tokens must be short-lived, verifiable without a database round-trip for signature/claims, and still revocable when a refresh family is revoked.
- Client registration must be strict: exact registered redirect URI, client-specific allowed audiences/scopes, and a client bound to one policy agent (`agent_id`).
- Dependencies must stay minimal and auditable; standard-library Ed25519 avoids an additional JWT framework.
- Errors must leak neither token state nor raw OAuth codes/tokens, using RFC 9457 Problem Details.

## Considered Options

1. **Opaque bearer tokens with database introspection on every request.**
   - Pros: immediate revocation by deleting a row; simple token format.
   - Cons: every MCP request needs a database lookup; token payload is unavailable across stateless verification; requires careful session-cache design.

2. **OAuth 2.0 implicit or resource-owner-password flows with static API keys.**
   - Pros: fewer redirect/token steps for scripts.
   - Cons: leaks credentials/tokens in browser history or client code, cannot safely rotate, prohibited by OAuth 2.1, and offers weak agent binding.

3. **JWT access tokens plus non-rotating refresh tokens.**
   - Pros: stateless JWT verification and simple refresh endpoint.
   - Cons: stolen refresh tokens remain valid until expiry; undetected replay; no family-level incident response.

4. **OAuth 2.1 authorization code with mandatory PKCE `S256`, RFC 8707 audience binding, short-lived Ed25519 JWTs, and rotating SHA-256-hashed refresh-token families (chosen).**
   - Pros: no client secrets, explicit audience binding, stateless signature verification, single-use codes/refresh tokens, automatic family revocation on replay, immediate access-token invalidation through an active-family check on `sid`, small dependency set.
   - Cons: requires persistent auth-code/refresh-family storage, active-family lookup for `/mcp`, and careful atomic rotation/consumption in the store.

## Decision

Chosen option: **Option 4 — OAuth 2.1 authorization code with mandatory PKCE `S256`, RFC 8707 audience binding, rotating SHA-256-hashed refresh tokens, and `sid`-bound Ed25519 JWTs for immediate family revocation.**

### Protocol and HTTP Contract

- `GET /.well-known/oauth-authorization-server` publishes issuer, authorization/token/revocation endpoints, `authorization_code`/`refresh_token` grants, `code_challenge_methods_supported: ["S256"]`, and public-client auth `none`.
- `GET` and `POST /oauth/authorize` accept the same authorization parameters. `response_type` must be `code`; `code_challenge` must be a 43-character base64url S256 digest; `code_challenge_method` must be `S256` (`plain` and missing PKCE are rejected).
- `redirect_uri` must exactly match an entry in the client's registered `redirect_uris` and must not contain a fragment.
- `resource` is required and must exactly match the gateway's configured `GATEWAY_AUDIENCE` and the client's registered `allowed_audiences`. The resolved audience is stored on the authorization code and later becomes the JWT `aud` claim.
- `client_id` resolves an `oauth_clients` row. That row binds the client to one policy agent (`agent_id`); the agent must exist in the loaded policy with `subject == "agent:<agent_id>"`. Requested scopes are limited to the intersection of client scopes and agent policy scopes, with no requested-scope escalation allowed.
- `POST /oauth/token` supports only `authorization_code` and `refresh_token`. `authorization_code` requires `code`, `client_id`, `redirect_uri`, and a valid `code_verifier` (43–128 characters from the RFC 7636 unreserved set). PKCE S256 verification compares the computed challenge against the stored challenge with `crypto/subtle.ConstantTimeCompare`.
- `POST /oauth/revoke` is idempotent and returns `200` for active, already-revoked, and unknown tokens. A refresh-token revocation revokes its entire family. A valid access token may be presented to locate and revoke its family when the client ID matches.

### Authorization Codes and Refresh Token Families

- Authorization codes are 256-bit random opaque values stored **only as SHA-256 hashes** in `oauth_auth_codes`, with client, agent, redirect URI, audience, scopes, PKCE challenge, expiry, `consumed_at`, and issued `family_id`.
- Consuming a code is atomic (`SELECT ... FOR UPDATE` in PostgreSQL; mutex-protected map in memory) and stores the first refresh token in the same transaction, so that a session cannot appear after somebody ended it. A consumed code is single-use. Replay of a consumed code revokes its issued family, emits an encrypted `oauth.auth_code.replay` audit event, and returns `invalid_grant`.
- Refresh tokens are 256-bit random opaque values stored **only as SHA-256 hashes** in `oauth_refresh_tokens` alongside `family_id`, client/agent/subject/audience/scopes, expiry, `revoked_at`, and `replaced_by_hash`.
- Every refresh exchange atomically checks the old row, marks it `replaced_by_hash = SHA-256(new token)`, and inserts the replacement in the same family. Presenting a rotated or revoked token (for example, a replayed old refresh token) immediately revokes the whole family, emits `oauth.refresh_token.reuse`, and returns `invalid_grant`.
- Access tokens are signed JWTs using the standard-library `crypto/ed25519` manager with a fixed header `{"alg":"EdDSA","typ":"JWT"}`. Required claims are `iss`, `sub` (`agent:<id>`), `aud`, `exp`, `iat`, `jti`, `scope`, `agent_id`, `sid` (refresh family ID), and `client_id`. Verification rejects non-EdDSA algorithms including `alg:none`, missing claims, wrong issuer/audience, expired tokens, future `iat`, tampered signatures, and trailing payload data.
- `/mcp` middleware verifies the JWT signature and claims, requires the policy agent to exist and match `sub == agent.subject` and `agent_id`, checks token scopes are a subset of agent policy scopes, and confirms `sid` references an active (unrevoked, unexpired) refresh-token family. Revoking or replaying a family therefore invalidates already-issued access JWTs on their next request.

### Error Handling and Observability

- OAuth errors are returned as RFC 9457 Problem Details with bounded `error` codes (`invalid_request`, `invalid_client`, `invalid_grant`, `invalid_scope`, `invalid_target`, `unauthorized_client`, `unsupported_grant_type`, `unsupported_response_type`, `server_error`); descriptions never echo tokens, codes, or unredacted client secrets.
- Token responses set `Cache-Control: no-store`, `Pragma: no-cache`, and `Content-Type: application/json`; authorization redirects set `Cache-Control: no-store`.
- OpenTelemetry spans cover `oauth.authorize`, `oauth.token`, and `oauth.revoke`; Prometheus counters record bounded events (`authorize`, `token_issued`, `refresh_rotated`, `refresh_reuse_detected`, `revoked`, `rejected`) and bounded rejection reasons without client IDs, agent IDs, tokens, or raw codes.

## Consequences

### Positive

- No static client secrets or API keys are needed for agent clients; a stolen authorization code is unusable without the PKCE verifier.
- Explicit `resource` validation prevents tokens issued for one audience from being accepted by another.
- Leaked refresh tokens have a narrow window: rotation makes replay detectable, and any replay revokes the whole family immediately.
- Access tokens remain stateless for signature/claim validation while `sid` provides immediate family-revocation semantics.
- Minimal dependency set: standard-library Ed25519, SHA-256, AES/rand and existing `jsonschema/v6`; no external JWT library.
- Negative security behavior is exercised by unit, HTTP, race, and contract tests (PKCE `plain`/missing/wrong verifier, code replay, refresh reuse, revoked family, wrong audience, tampered JWT, `alg:none`).

### Negative / Trade-offs

- Store operations (`ConsumeAuthCode`, `RotateRefreshToken`, `RevokeTokenFamily`) must be atomic; both in-memory and PostgreSQL implementations carry transaction/locking complexity.
- `/mcp` performs a session-family activity check in the store in addition to JWT verification, so access-token validation is not completely stateless.
- Authorization-code/refresh-token rows accumulate until cleanup/expiry jobs are introduced; expired rows are retained for audit/replay detection until a maintenance job purges them.
- Ed25519 signing keys must be rotated carefully; the current deployment injects a single seed via secret manager. Future key-ring support (`kid` header + multiple public keys) is needed for overlap rotation.

### Security and Cost Impact

- **Security posture:** Strong OAuth 2.1 public-client protection, audience confinement, strict client/agent binding, automatic family-wide revocation on code/refresh replay, and immediate invalidation of access tokens via `sid`. Residual risks include compromise of an active access token before its short TTL, compromise of the signing seed or policy file, and misconfiguration of registered client scopes/redirect URIs.
- **Operational cost:** Low compute overhead; PostgreSQL state is small (hashes/scopes only). TLS termination is expected at the ingress/ALB; tokens are never logged.
- **Operational ownership:** Maintainers own OAuth code and tests; operators own `oauth_clients` registration, signing-key/secret delivery, database availability, and clock synchronization.

## Upgrade Path

1. **Key rotation:** add a `kid` header and a key ring of active/previous Ed25519 public keys, overlapping old keys until the longest access-token TTL has elapsed; keep the signing seed in AWS Secrets Manager/KMS-backed storage.
2. **Client lifecycle:** add an operator-only client registration/admin workflow with audit trails and require `https` redirect URIs outside localhost development.
3. **Storage/scale:** keep atomic PostgreSQL transactions for code consumption and refresh rotation; add maintenance jobs for expired code/token rows and per-family indexes as volume grows.
4. **Revocation distribution:** if multiple gateway replicas need zero-latency shared revocation, keep the existing `IsTokenFamilyActive` contract backed by PostgreSQL (or a low-latency cache invalidated on family revoke).
5. **Deployment hardening:** keep the issuer/audience configuration explicit per environment, terminate TLS 1.2+ at the ingress, and route OTLP/Prometheus traffic only to internal observability endpoints.

## Links

- [RFC 6749 — OAuth 2.0 Authorization Framework](https://datatracker.ietf.org/doc/html/rfc6749)
- [RFC 7636 — Proof Key for Code Exchange (PKCE)](https://datatracker.ietf.org/doc/html/rfc7636)
- [RFC 8707 — Resource Indicators for OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc8707)
- [RFC 9457 — Problem Details for HTTP APIs](https://datatracker.ietf.org/doc/html/rfc9457)
- `api/openapi.yaml`, `internal/oauth/`, `internal/policy/middleware.go`, `migrations/0001_initial_schema.up.sql`
- `internal/oauth/service_test.go`, `internal/oauth/http_test.go`, `internal/oauth/jwt_test.go`, `internal/server/observability_test.go`
- ADR-001: OAuth 2.1 with PKCE and Bound Agent Identity
