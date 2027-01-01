# Agent registry and workload attestation

The policy file defines what an agent may call. The **agent registry** records which workload is allowed to act as that agent, who owns it, which version and image were approved, and which cryptographic identity must be presented. It is optional by default for upgrades and can be enforced globally.

## Registry model

Each registration is stored in the `agent_registry` table (migration `0009_agent_registry`) and can be managed with `mcp-gateway agents`:

| Field | Meaning |
| --- | --- |
| `agent_id` | Policy agent ID (same ID as `agents[].id` in the policy file) |
| `owner`, `team`, `environment` | Accountability and deployment context |
| `allowed_scopes` | Optional scope ceiling (the intersection with policy/client scopes is used) |
| `allowed_connectors` | Connector allowlist metadata for connector policy (stored now; connector enforcement is tracked in [#119–#136](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/119)) |
| `version`, `image_digest` | Approved build identity; digest must be `sha256:<64 lower-case hex>` |
| `client_id` | Expected OAuth client binding |
| `workload_identity` | Expected verified TLS client certificate identity: SPIFFE URI SAN, DNS name or subject |
| `public_key_thumbprint` | Expected DPoP public-key thumbprint (base64url SHA-256 JWK thumbprint) |
| `status` | `active`, `suspended` or `retired` |
| `review_expires_at` | Optional review deadline; after it the agent is rejected |
| `registered_by`, `approved_by`, `reason` | Audit metadata for the last change |

## CLI

Registration and update commands need `GATEWAY_DATABASE_URL` and the audit key settings (`GATEWAY_TRACE_KEK` or `GATEWAY_TRACE_KMS_KEY`); listing needs only `GATEWAY_DATABASE_URL`. Apply migrations first, for example by starting the gateway once.

Register an agent (the scope ceiling is optional; omit it to inherit the policy scopes):

```sh
mcp-gateway agents -register \
  -agent support-triage -owner support-platform -team support -environment production \
  -version 1.2.3 -image-digest sha256:<64 hex> \
  -workload-identity spiffe://cluster.example/ns/mcp/sa/support-triage \
  -client support-triage-client \
  -allowed-scopes mcp:tools:read,mcp:tools:call \
  -allowed-connectors tickets,kb \
  -review-by 2027-12-31 \
  -approved-by "alice@example.com" -reason "initial production registration"
```

`-approved-by` is required on every registration and update. The command records an encrypted audit event (`agent.registered`, `agent.updated`, `agent.suspended` or `agent.retired`) containing the approved fields, version, digest, identity, approver and reason. The CLI writes the audit record after saving the row; if auditing fails it reports that the registry was changed but the audit trail is incomplete.

Update only the fields you pass (`-update` preserves the rest):

```sh
# Change version/digest after a release review
mcp-gateway agents -update -agent support-triage -version 1.2.4 -image-digest sha256:<64 hex> \
  -approved-by "bob@example.com" -reason "release 1.2.4 reviewed"

# Suspend or reactivate immediately
mcp-gateway agents -update -agent support-triage -status suspended \
  -approved-by "security@example.com" -reason "incident 123"
mcp-gateway agents -update -agent support-triage -status active \
  -approved-by "security@example.com" -reason "incident 123 resolved"

# Retire an agent
mcp-gateway agents -update -agent support-triage -status retired \
  -approved-by "security@example.com" -reason "agent decommissioned"
```

Use `-review-by ""` to clear a review deadline, `-allowed-scopes ""` or `-allowed-connectors ""` to clear a list, and `-json` to print one JSON object per line. `mcp-gateway agents` without `-register`/`-update` lists the registry (only `GATEWAY_DATABASE_URL` is needed for listing).

## Enforcement

Turn on enforcement with:

```sh
GATEWAY_AGENT_REGISTRY_REQUIRED=true
GATEWAY_AGENT_ATTESTATION=client_id,workload_identity
```

`GATEWAY_AGENT_ATTESTATION` is a comma-separated list of required evidence kinds (default `client_id`). `none` keeps lifecycle, review-expiry and scope-ceiling checks but requires no per-request evidence.

| Evidence | What the gateway verifies |
| --- | --- |
| `client_id` | Registration has `client_id`; every authorization/token/client request matches it |
| `workload_identity` | Registration has `workload_identity`; a verified TLS client certificate on the token request and each `/mcp` request has that URI SAN, DNS name or subject. Requires the TLS listener and client CA (`GATEWAY_TLS_*`); TLS-terminating proxies fail closed |
| `dpop_key` | Registration has `public_key_thumbprint`; the client sends a DPoP proof at token issuance and every `/mcp` call, and the access token is bound to that exact key (verified at token issuance and `/mcp`) |

When enforcement is enabled:

1. **Authorization preflight** rejects unregistered, suspended, retired or review-expired agents (`unauthorized_client`), verifies `client_id` when required, and filters granted scopes to `allowed_scopes` (if the result is empty: `invalid_scope`).
2. **Token issuance** (authorization-code exchange, refresh and company access) re-checks status, review expiry, all configured evidence and the scope ceiling. Codes issued earlier are refused (`invalid_grant`) if the agent is suspended, retired, expired, changed identity or lost scopes. A refused token request does not consume the authorization code.
3. **Every `/mcp` request** checks the registry before policy evaluation. Failures return `401` and write best-effort audit event `mcp.agent.denied` with a reason (`not_registered`, `not_active`, `review_expired`, `evidence_missing`, `evidence_mismatch`, `scope_not_allowed`) and, when available, version/digest. Store failures fail closed (`503 auth_unavailable`).
4. **Allowed access audit events** (`mcp.tool.completed`, denials, lifecycle events, etc.) include `agent_status`, `agent_version`, `agent_image_digest`, `agent_owner`, `agent_environment` and `agent_attestation` (the verified evidence list) whenever the registry is enforced.

If enforcement is off (the default), existing behavior is unchanged; registered data can be populated first and enabled in staging/production without breaking current clients.

### Image digest, Kubernetes and workload identity

The gateway validates the `image_digest` format and records the approved version and digest in registry audit events and every access audit event. HTTP requests alone cannot prove which container image is running. In Kubernetes, bind the workload identity (SPIFFE ID or client certificate issued to a pod/ServiceAccount) to the approved image digest through workload identity issuance and admission policy (Project 3/4 image and admission controls, e.g. [#48](https://github.com/kpdagrt22/k8s-runtime-supplychain-hardening/issues/48), [#55](https://github.com/kpdagrt22/k8s-runtime-supplychain-hardening/issues/55)). Then requiring `workload_identity` means an altered pod that cannot obtain the expected certificate cannot get a token or call `/mcp`. Kubernetes ServiceAccount/Pod Identity metadata is represented through that workload identity; the gateway does not call the Kubernetes API from the request path.

### Relationship to approvers and company access

The agent registry is an additional layer, not a replacement for OAuth approvals or `GATEWAY_COMPANY_ACCESS`:

- Password/OIDC approval (`GATEWAY_APPROVERS`) still issues authorization codes; the authorization preflight and token exchange also check the registry.
- Company access (ID-JAG) still checks the identity provider statement and client proof; token issuance then checks the registry, and `/mcp` checks it on every call. Suspending an agent immediately stops both new company tokens (`oauth.company_access.refused` is audited) and existing access tokens (at the next request).
- `mcp-gateway sessions -end` still revokes sessions; the registry does not store credentials, only expected identity metadata.

### Key and identity rotation

An agent has one active workload identity and one active DPoP key thumbprint. To rotate:

1. Issue the new certificate/key or have the client generate a new DPoP key.
2. Update the registration with `-update -workload-identity ...` or `-update -dpop-jkt ... -approved-by ... -reason ...`. The change is audited.
3. Existing tokens bound to the old identity/key are refused at the next `/mcp` request because they no longer match the registry; the client signs in/refreshes with the new identity. Plan the cutover during a low-traffic window, or suspend the agent briefly while rotating.
4. Never put private keys or certificate material in registry fields—only public identities/thumbprints.

## Tests and evidence

- `internal/attestation/attestation_test.go` — requirement parsing, lifecycle, missing/mismatched evidence, scopes.
- `internal/store/memory/agents_test.go` — registration validation, storage and cloning.
- `internal/oauth/agent_registry_test.go` — preflight, authorization-code/refresh/company token enforcement, evidence kinds and scope ceilings.
- `internal/policy/agents_test.go` — `/mcp` rejection before policy evaluation, workload identity/DPoP key checks and `mcp.agent.denied` audit entries.
- `internal/server/agents_test.go` — version/digest/attestation fields in MCP access audit events.
- `cmd/gateway/agents_test.go` — CLI registration/update/list and audit events against PostgreSQL.
