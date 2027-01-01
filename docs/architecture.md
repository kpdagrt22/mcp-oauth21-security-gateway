# Architecture and threat model

## Executive Overview

Autonomous agents increasingly invoke MCP tools with real side effects: reading customer records, updating tickets, or triggering refunds. Static API keys and coarse MCP server access cannot express which agent is acting, for which tenant, on which tool, with what data-handling constraints. This repository provides the missing enforcement layer between agents and MCP servers:

- **OAuth 2.1 authorization server** with authorization code + mandatory PKCE `S256`, strict registered redirect URIs, explicit `resource`/audience binding, single-use hashed codes, rotating hashed refresh tokens, replay-triggered family revocation, and Ed25519 (EdDSA) access JWTs.
- **Policy-enforcing MCP proxy** with a default-deny JSON-RPC method allowlist (`initialize`, `notifications/initialized`, `ping`, `tools/list`), full `tools/call` RBAC/ABAC evaluation, per-tool token-bucket rate limits, strict JSON-RPC validation, and bounded request bodies.
- **Redaction and encrypted audit** using trace-only policy argument redaction + PII/secret scrubbing, AES-256-GCM envelope encryption with per-record DEKs and canonical AAD, and PostgreSQL `UPDATE`/`DELETE`/`TRUNCATE` immutability triggers.
- **Observability** with W3C trace context propagation, spans across HTTP/OAuth/policy/audit/upstream proxy, structured `slog` `trace_id`/`span_id` correlation, optional OTLP/HTTP export, and an isolated Prometheus metrics listener with strictly bounded low-cardinality labels.
- **Deployable infrastructure** in `deploy/terraform/` that consumes Project 1 VPC/KMS outputs to run the distroless, non-root gateway on ECS Fargate in private subnets with KMS-encrypted RDS PostgreSQL 16, AWS Secrets Manager, CloudWatch Logs, HTTPS-only ALB, and WAF.

See [ADR-001](adr/ADR-001-oauth21-pkce-and-bound-agent-identity.md), [ADR-002](adr/ADR-002-oauth21-pkce-and-refresh-rotation.md), [ADR-003](adr/ADR-003-envelope-encryption-and-append-only-audit.md), and [ADR-004](adr/ADR-004-approver-sign-in.md) for the decision records and threat models.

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

For a view by risk, with the gaps, see [The gateway and the OWASP MCP Top 10](owasp-mcp-top-10.md). For what happens when PostgreSQL, KMS, the identity provider, the upstream MCP server or telemetry dependencies fail, see [Fail-open and fail-closed behavior](failure-modes.md).

| Threat | Control | Evidence |
| --- | --- | --- |
| Token requested by someone who only knows a `client_id` | A listed approver must sign in and approve the agent; same answer for every failed sign-in; attempts limited per username; approval audited before the code is issued | `internal/oauth/approvers.go`, `internal/oauth/consent_test.go` |
| Company login: forged, replayed or foreign ID token; sign-in or approval forced from another website | Signature, issuer, audience, expiry and nonce checked; PKCE and state; the encrypted state is bound to the browser by a cookie; a code is issued only for the encrypted ticket on the page that the signed-in person sees | `internal/oauth/company.go`, `internal/oauth/company_test.go`, `internal/oauth/keycloak_test.go` |
| Company access: forged, foreign or stolen statement about a person | Signature with the published keys of one trusted provider, only ES256 and RS256; type, issuer, tenant, audience, client, lifetime and MCP server checked; works once across all gateways; the client must prove who it is with a secret or a key; no refresh token, so the provider decides again after a few minutes | `internal/oauth/company_access.go`, `internal/oauth/company_access_test.go`, `internal/oauth/client_auth_test.go`, `cmd/gateway/company_access_test.go` |
| Clickjacking or script injection on the approval page | `frame-ancestors 'none'`, no scripts allowed, escaped template, `303` so the browser drops the password | `internal/oauth/consent.go` |
| Stolen authorization code or token replay | Single-use codes stored only as SHA-256 hashes; replay revokes the issued family and audits `oauth.auth_code.replay` | `internal/oauth/service.go`, `internal/oauth/service_test.go` |
| PKCE downgrade / public client interception | Only `S256` accepted; 43-char challenge; constant-time verifier check; `plain`/missing PKCE rejected | `internal/oauth/pkce.go`, `internal/oauth/pkce_test.go` |
| Refresh-token theft or replay | Rotating opaque tokens stored as SHA-256 hashes; reuse of rotated/revoked token revokes whole `family_id`, audits `oauth.refresh_token.reuse`, and invalidates access JWTs via active `sid` check | `internal/oauth/service.go`, `internal/store/postgres/postgres.go`, `internal/policy/middleware.go` |
| Token substitution across audiences, also between several MCP servers of one gateway | Required explicit `resource` equals the address of a configured server and is in the client's `allowed_audiences`; JWT `aud` bound and verified | `internal/oauth/service.go`, `internal/oauth/jwt.go`, `cmd/gateway/servers_test.go` |
| Forged/`alg:none`/tampered JWT | Fixed `EdDSA`/`JWT` header, ed25519 signature verified before claims; `iss`, `aud`, `exp`, `iat`, `jti`, `scope`, `agent_id`, `sid`, `client_id` validated | `internal/oauth/jwt_test.go`, `internal/policy/middleware_test.go` |
| Unbound agent or scope escalation | Client bound to one `agent_id`; agent must exist with `subject == agent:<id>`; token scopes must be subset of agent policy scopes | `internal/policy/middleware.go`, `internal/policy/policy_test.go` |
| Arbitrary MCP method proxying | Default-deny method allowlist; `tools/call` goes through policy; unknown methods return `403 method_denied` and are encrypted-audited | `internal/server/mcp.go`, `internal/server/observability_test.go` |
| Policy bypass through JSON that parsers read differently | Unknown or differently cased envelope fields, repeated keys and invalid UTF-8 are refused with `400`, and so are the tool name and the arguments that a rule reads in another letter case; numbers are compared exactly | `internal/guardrails/strictjson.go`, `internal/policy/arguments.go` |
| Policy bypass through MCP headers that differ from the body | `Mcp-Method` and `Mcp-Name` must match the body, repeated MCP headers are refused; only MCP headers are forwarded | `internal/server/headers.go`, `internal/server/client_compat_test.go` |
| One agent uses the MCP session of another one | The gateway signs the session ID together with the sign-in that started the session, and refuses all others | `internal/server/sessions.go`, `internal/server/sessions_test.go` |
| DNS rebinding from a browser | Requests with a foreign `Origin` header are refused before authentication | `internal/server/origin.go` |
| Authorization server mix-up | `iss` in every authorization response (RFC 9207) | `internal/oauth/service.go` |
| Tool authorization bypass / order confusion | All matching rules evaluated; any matching `deny` overrides `allow`; default deny; required scopes and roles enforced | `internal/policy/policy.go`, `internal/policy/condition.go` |
| Tool poisoning: the MCP server changes a tool after its review | With approved tools, agents get the reviewed definition or nothing; calls to a changed tool are refused, also if the check fails | `internal/tools/`, `internal/server/approvedtools_test.go` |
| Compromised agent keeps working | `mcp-gateway sessions -end` revokes its tokens in the database, which every request checks; it repeats until no request in progress can add a new one | `internal/store/postgres/sessions_test.go`, `cmd/gateway/sessions_test.go` |
| Trial mode stays on by mistake | Off by default, and only `true` turns it on; warning at the start and on the approval page, metric `gateway_trial_mode` for an alert | `internal/server/trial_test.go`, `internal/config/config.go` |
| Slowloris / oversized body / malformed JSON-RPC | `http.Server` timeouts; `http.MaxBytesReader` (413); strict JSON-RPC envelope/response validation (400/502) | `internal/server/server.go`, `internal/guardrails/jsonrpc.go` |
| Tool abuse / resource exhaustion | Per-agent/per-tool token-bucket limiter returning `429` + `Retry-After` | `internal/guardrails/ratelimit.go`, `internal/server/mcp_test.go` |
| PII/token leakage in logs or traces | Trace-only PII/secret scrubbing + policy argument paths (`mask`, keyed HMAC `hash`, `remove`); access logs only bounded fields; tokens never logged | `internal/guardrails/redact.go`, `internal/observability/middleware.go` |
| Plaintext audit data in DB/backups | Per-record random DEK + 12-byte AES-256-GCM nonce; canonical AAD bound to `event_id` + `agent_id`; no plaintext trace column | `internal/crypto/envelope/`, `internal/audit/audit.go` |
| Audit tampering/deletion | PostgreSQL `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE` triggers raise `audit_events is append-only` | `migrations/0001_initial_schema.up.sql`, `internal/store/postgres/postgres_integration_test.go` |
| Database administrator removes or changes audit records | Each record has a number in its encrypted content; `audit -verify` finds gaps, changes and, with the log, a cut-off end | `internal/audit/chain.go`, `internal/store/postgres/audit_chain_test.go` |
| Old records leave the database unnoticed, or get lost on the way to an archive | Only records in a complete file with the same content are deleted; an encrypted record says which | `internal/audit/archive.go`, `internal/store/postgres/archive_test.go` |
| Agent hangs up to avoid an audit record | Records are written even if the request is canceled | `internal/audit/audit.go`, `internal/server/mcp_test.go` |
| Upstream TLS downgrade / SSRF redirect | Upstream `http.Transport` enforces `TLSClientConfig.MinVersion = tls.VersionTLS12`; redirects disabled; upstream URL is validated operator configuration; client Authorization header not forwarded | `internal/server/mcp.go`, `deploy/terraform/network.tf` |
| Secret sprawl / static credentials | Public clients with PKCE; Secrets Manager for signing seed/KEK/DB URL in deployment; no AWS credentials in code; Gitleaks gate | `deploy/terraform/secrets.tf`, `.github/workflows/ci.yml` |
| Container compromise | Distroless static non-root image (`65532:65532`), read-only root filesystem, no shell, ECS Exec disabled, task role has zero AWS permissions | `Dockerfile`, `deploy/terraform/ecs.tf`, `deploy/terraform/iam.tf` |

## OAuth 2.1 & MCP Sequences

```mermaid
sequenceDiagram
    autonumber
    participant Agent as MCP Agent (public client)
    actor Approver
    participant GW as Gateway
    participant DB as PostgreSQL
    Agent->>GW: POST /mcp without a token
    GW-->>Agent: 401 with the URL of the protected resource metadata
    Agent->>GW: GET resource metadata, then authorization server metadata
    Agent->>Approver: Open /oauth/authorize (client_id, registered redirect_uri, PKCE S256, resource, scope)
    Approver->>GW: GET /oauth/authorize
    GW->>DB: Load the client, unless it is in GATEWAY_CLIENTS
    GW->>GW: Verify agent binding, redirect_uri, scopes, audience
    GW-->>Approver: Approval page
    Approver->>GW: POST username, password, decision
    GW->>DB: Audit oauth.authorize.approved
    GW->>DB: Store SHA-256(auth code), challenge, audience, scopes
    GW-->>Agent: 303 redirect_uri?code=...&iss=...&state=... (through the browser)
    Agent->>GW: POST /oauth/token (code, code_verifier, redirect_uri, client_id)
    GW->>GW: Verify PKCE S256 constant-time
    GW->>DB: Use up the code and store SHA-256(refresh token) in one step
    GW->>GW: Sign Ed25519 JWT (iss,sub,aud,exp,iat,jti,scope,agent_id,sid,client_id)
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

With [company access](reference.md#company-access), there is no approval page and no refresh token:

```mermaid
sequenceDiagram
    autonumber
    actor Person
    participant Client
    participant IdP as Identity provider
    participant GW as Gateway
    participant DB as PostgreSQL
    Person->>Client: Signs in at the company, once
    Client->>IdP: Asks for a statement for this gateway
    IdP->>IdP: May this person use the gateway with this client?
    IdP-->>Client: ID-JAG, valid for a few minutes
    Client->>GW: POST /oauth/token (assertion, and its secret or client_assertion)
    GW->>GW: Verify the client, the signature and every claim
    GW->>GW: First matching entry in "people" -> agent of the policy
    GW->>DB: Remember the statement, so that it works once
    GW->>DB: Session and audit oauth.company_access.granted (person, client, agent)
    GW-->>Client: access_token
    Client->>GW: POST /mcp (Bearer JWT), as above
    Note over Client,GW: When the token expires, the client needs a new statement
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
        Auth->>Guard: Token-bucket rate limit, redacted trace copy
    else unknown method
        Auth-->>Agent: 403 method_denied + audit event
    end
    Guard->>Proxy: Validated JSON-RPC envelope
    Proxy->>Up: POST upstream + traceparent (no Authorization)
    Up-->>Proxy: JSON-RPC response (JSON or event stream)
    Proxy->>Proxy: Validate JSON-RPC response + scrub trace copy
    Proxy->>Audit: audit.record -> audit.encrypt -> audit.persist
    Audit-->>Proxy: encrypted row stored
    Proxy-->>Agent: 200 JSON-RPC response (forwarded payload intact)
```

## ADR Index

- [ADR-001: OAuth 2.1 with PKCE and Bound Agent Identity](adr/ADR-001-oauth21-pkce-and-bound-agent-identity.md)
- [ADR-002: OAuth 2.1 PKCE and Refresh-Token Rotation](adr/ADR-002-oauth21-pkce-and-refresh-rotation.md)
- [ADR-003: Envelope Encryption and Append-Only Audit Log](adr/ADR-003-envelope-encryption-and-append-only-audit.md)
- [ADR-004: Approver Sign-In on the Authorization Endpoint](adr/ADR-004-approver-sign-in.md)
- [ADR-005: Clients That Describe Themselves](adr/ADR-005-clients-that-describe-themselves.md)
- [ADR-006: Company Login for Approvers](adr/ADR-006-company-login.md)
- [ADR-007: Approved Tool Definitions](adr/ADR-007-approved-tool-definitions.md)
- [ADR-008: Numbered Audit Records](adr/ADR-008-numbered-audit-records.md)
- [ADR-009: Archive of Old Audit Records](adr/ADR-009-archive-of-old-audit-records.md)
- [ADR-010: Audit Key in AWS KMS](adr/ADR-010-audit-key-in-aws-kms.md)
- [ADR-011: Several MCP Servers Behind One Gateway](adr/ADR-011-several-mcp-servers.md)
- [ADR-012: Company Access Without an Approval](adr/ADR-012-company-access.md)
- [ADR template](adr/000-template.md)
