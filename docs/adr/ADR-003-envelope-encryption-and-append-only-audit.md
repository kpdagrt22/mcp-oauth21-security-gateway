# ADR-003: Envelope Encryption and Append-Only Audit Log

- **Status:** Accepted
- **Date:** 2026-12-21
- **Deciders:** @kpdagrt22
- **Technical story:** Mega-PR #2 (`feat/oauth21-policy-guardrails-audit`) and Mega-PR #3 observability/audit hardening
- **Supersedes:** N/A
- **Related:** [ADR-002: OAuth 2.1 PKCE and Refresh-Token Rotation](ADR-002-oauth21-pkce-and-refresh-rotation.md)

## Context

The gateway proxies MCP `tools/call` requests and OAuth security actions that may contain sensitive customer data (emails, phone numbers, payment-like identifiers) and security-relevant metadata. Operators need durable, tamper-evident audit evidence for incident response without turning PostgreSQL or logs into a plaintext PII store. At the same time, the runtime must remain simple enough to run locally in distroless containers/CI and later move to AWS KMS without changing the audit call sites.

Threats to address:

- **Confidentiality:** database backups, SQL read access, or accidental log lines must not expose trace content or tokens.
- **Integrity / tamper evidence:** an application bug, compromised role, or operator SQL statement must not silently alter or delete audit rows.
- **PII minimization:** traces copied for audit/logging must be redacted before encryption/persistence; forwarded tool requests/responses must remain functionally intact for MCP clients.
- **Key management:** local/CI must work without AWS dependencies, while production needs a KMS-backed KEK abstraction with context binding.

## Decision Drivers

- Per-record encryption rather than a single static key; compromise of one record's DEK should not expose other records.
- Authenticated encryption with AAD that binds ciphertext and wrapped DEKs to both `event_id` and `agent_id`.
- Append-only database semantics enforced independently of application code, including update/delete/truncate attempts.
- No plaintext trace column in the audit schema; only encrypted columns and minimal indexed metadata.
- Trace-only PII redaction using policy-declared argument paths and generic secret/PII patterns, without mutating forwarded payloads.
- Key-wrapper abstraction that maps cleanly to AWS KMS encryption context in Project 3; local AES-256-GCM KEK for dev/CI.
- Operationally observable encryption/persistence outcomes (OpenTelemetry spans and bounded Prometheus counters) without leaking plaintext.

## Considered Options

1. **Plaintext JSONB audit table.** Simple to query, but violates PII/confidentiality goals and exposes everything to SQL readers/backups.
2. **PostgreSQL disk encryption only (or a single static application key).** Protects at-rest media/backups but database readers and application compromise still see plaintext; one static key has no per-record isolation.
3. **Envelope encryption with per-record DEKs + application-only immutability.** Good confidentiality, but a DB role or SQL injection could still update/delete rows unless the database enforces immutability.
4. **Per-record AES-256-GCM envelope encryption with canonical AAD, KMS-ready `KeyWrapper`, and PostgreSQL append-only triggers plus trace-only redaction (chosen).**
   - Pros: per-record DEK isolation, authenticated binding to event/agent, no plaintext trace column, DB-enforced immutability for UPDATE/DELETE/TRUNCATE, local/CI operations with no network dependency, direct KMS upgrade path.
   - Cons: audit data is not searchable by plaintext trace fields; requires a decrypting reader with the right key; retired keys must be retained for historical decryption.

## Decision

Chosen option: **Option 4 — per-record AES-256-GCM envelope encryption with canonical AAD, KMS-ready `KeyWrapper`, append-only PostgreSQL triggers, and trace-only PII redaction.**

### Envelope Format and Cryptography

- `internal/crypto/envelope` defines:
  - `KeyWrapper` interface: `KeyID()`, `WrapDEK(ctx, dek, eventID, agentID)`, `UnwrapDEK(ctx, wrapped, eventID, agentID)`.
  - Local `AESGCMKeyWrapper`: 256-bit KEK (base64url 32 bytes via `GATEWAY_TRACE_KEK`), wraps each per-record DEK with AES-256-GCM using a random 12-byte nonce and the same AAD; wrapped format is `nonce || ciphertext`.
  - `Encryptor`: for every record generates a fresh random 256-bit DEK (`crypto/rand`), a fresh random 12-byte nonce, and seals the JSON plaintext with AES-256-GCM using AAD. The DEK is wrapped via `KeyWrapper`, then zeroed from memory (`clear`).
- **Canonical AAD:** `AAD(eventID, agentID) = "mcp-oauth21-gateway:audit:v1\x00" + eventID + "\x00" + agentID`. The same AAD is used when wrapping/unwrapping the DEK and sealing/opening the ciphertext. Decryption fails with a generic `ErrDecrypt` if ciphertext, nonce, wrapped DEK, key ID, `event_id`, or `agent_id` is modified or mismatched.
- **Record key material:** each stored audit row has `key_id`, `wrapped_dek`, `nonce` (12 bytes), and `ciphertext`; `key_id` identifies which KEK wrapper can unwrap the record for future key rotation.

### Audit Schema and Immutability

`migrations/0001_initial_schema.up.sql` creates `audit_events` with only:

```text
event_id      TEXT PRIMARY KEY
agent_id      TEXT NOT NULL
event_type    TEXT NOT NULL
occurred_at   TIMESTAMPTZ NOT NULL
key_id        TEXT NOT NULL
wrapped_dek   BYTEA NOT NULL CHECK (octet_length(wrapped_dek) > 0)
nonce         BYTEA NOT NULL CHECK (octet_length(nonce) = 12)
ciphertext    BYTEA NOT NULL CHECK (octet_length(ciphertext) > 0)
```

There is **no plaintext trace or payload column**. Immutability is enforced by PostgreSQL, not only the application:

- `BEFORE UPDATE OR DELETE` row trigger `audit_events_no_update_delete` raises `audit_events is append-only`.
- `BEFORE TRUNCATE` statement trigger `audit_events_no_truncate` raises the same exception.
- The down migration drops the triggers, table, and function cleanly for lab teardown/upgrade tests.

`internal/store/postgres/postgres_integration_test.go` (gated by `GATEWAY_TEST_DATABASE_URL`) verifies migrations up/down, encrypted insert/fetch/decrypt round-trip, tampered ciphertext/wrapped-DEK and wrong event/agent AAD failures, and trigger rejection of `UPDATE`, `DELETE`, and `TRUNCATE`.

### Trace-Only Redaction

- Policy-declared argument redaction (`arguments.<path>` with `mask`, keyed HMAC-SHA256 `hash`, or `remove`) and generic PII/secret scrubbing (emails, phone numbers, Bearer/JWT/API tokens, API keys, credit-card-like numbers, government-ID-like patterns) are applied to **copies** used for audit traces and logs.
- Forwarded MCP requests and upstream responses are **not mutated**; tools receive/return their intended data. Audit/access logs never include request bodies, query strings, Authorization headers, tokens, or unredacted arguments.
- OAuth security events (`oauth.auth_code.replay`, `oauth.refresh_token.reuse`, `oauth.token.revoked`, `mcp.method.denied`, `mcp.tool.denied`, `mcp.tool.rate_limited`, `mcp.tool.completed`, `mcp.upstream.error`, etc.) are recorded as encrypted audit events. They carry bounded identifiers (client/family IDs or policy reasons), never raw tokens or raw authorization codes.
- `/mcp` fails closed (`500 audit_failed`) if an executed request's audit event cannot be encrypted/persisted before returning a success response. OAuth replay/revocation paths log audit emission failures while still completing family revocation.

### Observability

- OpenTelemetry spans: `audit.record`, `audit.encrypt`, `audit.persist`, with bounded attributes (`audit.event_type`, `audit.outcome`) and no trace payload/tokens.
- Prometheus counter: `gateway_audit_operations_total{operation,outcome}` with `operation ∈ {encrypt, persist}` and `outcome ∈ {success, error}`; no high-cardinality labels.

## Consequences

### Positive

- Database rows/backups/read replicas never contain plaintext audit traces; each record is independently encrypted under a fresh DEK.
- AAD binds encrypted data to one event and agent; swapping `agent_id`/`event_id` or tampering with fields causes authenticated decryption failure.
- PostgreSQL triggers provide defense in depth against accidental or malicious SQL `UPDATE`/`DELETE`/`TRUNCATE`.
- PII is scrubbed before persistence/logging while tool semantics remain intact.
- Local/CI works without AWS credentials, and the `KeyWrapper` boundary makes KMS adoption a focused change.

### Negative / Trade-offs

- Encrypted traces cannot be queried/searched by content in SQL; only metadata (`event_id`, `agent_id`, `event_type`, `occurred_at`, `key_id`) is available to the database. Incident workflows must decrypt through the audit reader.
- Key rotation is not automatic. Old keys must stay in `GATEWAY_TRACE_OTHER_KEYS` to decrypt old rows, see [Replace the keys](../reference.md#replace-the-keys).
- The local KEK wrapper is only as strong as secret delivery for `GATEWAY_TRACE_KEK`; production should use AWS KMS or an external KMS/HSM.
- `/mcp` adds one synchronous encryption+insert per completed request; this is intentional for fail-closed auditing and is measurable via `gateway_audit_operations_total`.

### Security and Cost Impact

- **Security posture:** Strong confidentiality and tamper evidence for audit traces, explicit PII minimization, and fail-closed audit on executed MCP calls. Residual risks include compromise of the KEK/signing environment, loss of historical keys (making old audit rows undecryptable), and a privileged database owner disabling triggers (mitigated by managed Postgres controls, backups, and KMS key policies).
- **Operational cost:** Small CPU cost for AES-256-GCM/batch inserts and a few extra bytes per record (DEK wrap + nonce + tag). KMS adoption will add per-request KMS API costs if wrapping directly; caching/batching can be considered.
- **Operational ownership:** Maintainers own envelope format, migration triggers, redaction tests, and audit call sites; operators own KMS keys/KEK rotation, database backups/restores, and access to decrypting readers.

## Upgrade Path

1. **AWS KMS `KeyWrapper`** (done differently in [ADR-010](ADR-010-audit-key-in-aws-kms.md)): implement `KeyWrapper` using `kms.Decrypt`/`kms.GenerateDataKey` (or `Encrypt`/`Decrypt` for DEKs), mapping `event_id` and `agent_id` to KMS `EncryptionContext`, and return the KMS key ARN/alias as `KeyID()`. No audit table schema change is required; `wrapped_dek` stores the KMS ciphertext blob.
2. **Key rotation / multi-key ring** (done, with `GATEWAY_TRACE_OTHER_KEYS`): make the wrapper hold a current key plus previous key IDs; `UnwrapDEK` selects by `record.key_id`, while new records always use the current key. Keep retired KEKs available for the retention period.
3. **Immutable external archive** (done differently in [ADR-009](ADR-009-archive-of-old-audit-records.md)): stream `audit_events` rows (still encrypted) to an S3 bucket with Object Lock or to a separate append-only logging account for defense against privileged DB operators; use the same envelope format or re-wrap with KMS.
4. **Retention and maintenance:** add scheduled jobs for expired auth-code/refresh-token cleanup; keep audit retention explicit and documented for compliance needs.
5. **Reader tooling:** provide an authorized decrypt/verify CLI or read-only service using `KeyWrapper.UnwrapDEK` and AAD checks, with access audited separately.

## Links

- [NIST SP 800-38D — GCM Mode of Operation](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [RFC 9457 — Problem Details for HTTP APIs](https://datatracker.ietf.org/doc/html/rfc9457)
- `internal/crypto/envelope/`, `internal/audit/audit.go`, `internal/guardrails/redact.go`
- `migrations/0001_initial_schema.up.sql`, `migrations/0001_initial_schema.down.sql`
- `internal/store/postgres/postgres.go`, `internal/store/postgres/postgres_integration_test.go`
- `internal/crypto/envelope/envelope_test.go`, `internal/audit/audit_test.go`, `internal/server/observability_test.go`
- [ADR-002: OAuth 2.1 PKCE and Refresh-Token Rotation](ADR-002-oauth21-pkce-and-refresh-rotation.md)
