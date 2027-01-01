# Compliance control mapping and audit evidence matrix

This is the authoritative map from what the gateway actually implements to the evidence a security reviewer or auditor can inspect. It covers the gateway repository (`mcp-oauth21-security-gateway`) and the controls owned by this component; infrastructure repositories (landing zone, EKS platform, runtime hardening) are referenced where they provide customer-side evidence.

**Status: living document — last reviewed 2026-12-29.** Update it in the same pull request whenever a control, configuration setting, audit event, table, or test changes.

## Important limits: what this document is and is not

- **It supports evidence for controls; it does not certify compliance.** The gateway is not SOC 2, ISO 27001/42001, HIPAA, PCI DSS, NIST AI RMF, or EU AI Act certified. A customer's auditor, assessor, or legal counsel must determine applicability and sufficiency.
- **“Gateway” vs “customer”.** Rows marked *Customer* are outside this repository: identity provider, cloud accounts/IAM, network and TLS ingress, PostgreSQL backups/HA, SIEM, retention policy, staffing of approvers, data classification, privacy notices, and legal assessments.
- **Control references are indicative**, not a legal interpretation. Framework versions and regulatory guidance change; verify against the current published standard and your scope.
- **No raw secrets or payloads are evidence.** Audit records are encrypted; commands decrypt metadata locally. Never attach decrypted customer data, tokens, keys, or database URLs to an audit package.

## How to reproduce the evidence

Run from the repository root unless noted:

| Evidence | Command / source |
| --- | --- |
| Full unit, integration-style, and race test suite | `go test -race -cover ./...` (CI runs this with PostgreSQL and Keycloak services) |
| Contract-first API checks | `go test ./internal/contract/...` against `api/openapi.yaml` |
| Static analysis and vulnerability checks | `go vet ./...`, `golangci-lint run ./...`, CodeQL workflow, `govulncheck ./...` |
| Secret scanning | Gitleaks CI job (`.github/workflows/ci.yml`) |
| Policy validation | `mcp-gateway -check-policy <policy.json>` and `mcp-gateway -check-servers <servers.json>` |
| Audit trail and tamper-evidence | `mcp-gateway audit -verify -log <gateway.log>`; `mcp-gateway audit -since 24h` |
| Old-record archive integrity | `mcp-gateway archive ...` and `mcp-gateway audit -archive ...` (see `docs/reference.md`) |
| Unused permissions / access review input | `mcp-gateway permissions -since 2160h` |
| Session inventory and emergency end | `mcp-gateway sessions`, `mcp-gateway sessions -end ...` |
| Kubernetes chart checks | `helm lint --strict` and `scripts/test-chart.sh` (CI `chart` job) |
| Deployment/IaC checks | `terraform fmt -check -recursive deploy/terraform`, `terraform validate`, TFLint, Checkov (CI `ci` job) |
| Release components and reproducibility | `docs/check-a-release.md`, signed release SBOM/checksums, `scripts/` release checks |

## Evidence sources in the repository

| Source | What it contains | Integrity / handling |
| --- | --- | --- |
| `audit_events` table (PostgreSQL) | Append-only encrypted audit records: `event_id`, `agent_id`, `event_type`, `occurred_at`, `key_id`, `wrapped_dek`, `nonce`, `ciphertext`, chain position | `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE` triggers; encrypted trace payload; chain verification via `audit -verify` |
| `oauth_auth_codes`, `oauth_refresh_tokens` | Hashed single-use codes and refresh-token families, client/agent/subject/audience/scopes, approval attribution, optional DPoP/certificate bindings | Hashes only; sessions ended by revoking families; old access tokens checked against active family |
| `oauth_clients` | Registered clients and agent binding; optional `require_dpop` | Operator-controlled rows in PostgreSQL; no dynamic client registration |
| `agent_registry` | Registered agent owner/team/environment, allowed scopes/connectors, version/image digest, workload identity/DPoP key/client binding, status and review deadline | CLI-managed (`mcp-gateway agents`); every change writes an encrypted audit event |
| OAuth events | `oauth.authorize.approved`, `oauth.authorize.sign_in_failed`, `oauth.auth_code.replay`, `oauth.refresh_token.reuse`, `oauth.token.revoked`, `oauth.session.ended`, `oauth.approval.canceled`, `oauth.company_access.granted`, `oauth.company_access.refused`, `oauth.token.cleanup` | Written through the encrypted audit recorder |
| MCP events | `mcp.tool.completed`, `mcp.tool.denied`, `mcp.tool.would_deny`, `mcp.tool.rate_limited`, `mcp.method.denied`, `mcp.session.refused`, `mcp.agent.denied`, `mcp.tool.changed`, `mcp.instructions.changed` (names as emitted in code); enforced registry access events include agent version, image digest and verified evidence | Redacted arguments; tool/agent/session correlation |
| Agent registry events | `agent.registered`, `agent.updated`, `agent.suspended`, `agent.retired` with owner, version, image digest, identities, status, approved_by and reason | CLI-managed; encrypted audit record after every change |
| Structured logs and OTLP traces | `slog` JSON lines with bounded fields and trace/span IDs; optional OTLP/HTTP; Prometheus on dedicated listener | Tokens/arguments not logged; log retention/access is customer-owned |
| Source tests | `internal/oauth/*_test.go`, `internal/policy/*_test.go`, `internal/audit/*_test.go`, `internal/server/*_test.go`, `internal/store/postgres/*_test.go`, `internal/contract/contract_test.go` | Reproducible claims; names are cited in the matrix below |
| Infra/deployment | `deploy/terraform/`, Helm chart, Dockerfile, CI workflows | Customer/operator deploys and monitors; see Project 1/2/3/4 repos for platform controls |

## Control matrix

Status legend: **Implemented** = code/docs/tests in this repository; **Partial** = useful evidence exists but a known gap remains; **Customer** = outside this component.

### 1. Identity, authentication, and access control

| ID | Control / claim | Gateway evidence (source, event, test) | Responsibility | Gaps / roadmap | Verify |
| --- | --- | --- | --- | --- | --- |
| IAM-1 | Only approved agents receive tokens; approval is bound to a person | `internal/oauth/service.go`; `oauth.authorize.approved` and `oauth.authorize.sign_in_failed` events; consent page with CSP; `internal/oauth/consent_test.go`, `approvers_test.go` | Gateway + customer approvers/IdP | Per-connector approval workflow is planned (#131); human-oversight evidence model (#174) | `go test ./internal/oauth/...`; `mcp-gateway audit -type oauth.authorize.approved` |
| IAM-2 | OAuth 2.1 authorization code + mandatory PKCE S256; no implicit/password grants | `internal/oauth/pkce.go`, `service.go`, `http.go`; OpenAPI contract; `pkce_test.go`, `service_test.go` | Gateway | None for the MCP authorization flow | `go test ./internal/oauth/...`, `go test ./internal/contract/...` |
| IAM-3 | Access tokens are short-lived, audience-bound, issuer-bound, agent-bound JWTs | `internal/oauth/jwt.go`; `internal/policy/middleware.go`; `jwt_test.go`, `middleware_test.go`, `http_test.go` | Gateway | Token-signing key in hardware/KMS is roadmap (#108, #143); current production seed is an operator-supplied environment secret | `go test ./internal/oauth/... ./internal/policy/...` |
| IAM-4 | Refresh tokens rotate; reuse revokes the session family and access tokens | `internal/oauth/service.go`, `internal/store/postgres/postgres.go`; `oauth.refresh_token.reuse` event; `service_test.go`, `postgres_integration_test.go`, `sessions_test.go` | Gateway | None for token families | `go test ./internal/oauth/... ./internal/store/postgres/...` |
| IAM-5 | Sender-constrained tokens when required: DPoP (`cnf.jkt`) and mTLS certificate binding (`cnf.x5t#S256`) | `internal/oauth/dpop.go`, `binding.go`, `client_auth.go`, `internal/policy/middleware.go`; migration `0008_token_binding`; `dpop_test.go`, `mtls_test.go`, `internal/policy/dpop_test.go`, `internal/server/tls_test.go`; `docs/sender-constrained-tokens.md` | Gateway + customer client configuration/PKI | Proxies that terminate TLS cannot satisfy certificate binding by design; HSM/FIPS (#143) and SPIFFE service identity (#140) remain separate | `go test ./internal/oauth/... ./internal/policy/... ./internal/server/...` |
| IAM-6 | Company identity-provider login for approvals (OIDC) is secure against forged/replayed tokens and CSRF | `internal/oauth/company.go`, `company_http.go`; `company_test.go`, `keycloak_test.go` | Customer IdP + gateway | Single IdP provider; multi-IdP trust routing is roadmap (#146) | `go test ./internal/oauth/...` (Keycloak service in CI) |
| IAM-7 | Company access (ID-JAG / Enterprise-Managed Authorization) checks issuer, tenant, audience, client, lifetime, single use, and client proof | `internal/oauth/company_access.go`; `oauth.company_access.granted/refused` events; `company_access_test.go`, `client_auth_test.go` | Customer IdP + gateway | Customer must configure provider policies; multi-provider support (#146) | `go test ./internal/oauth/...` |
| IAM-8 | Agents cannot impersonate another agent or use sessions from another sign-in | `internal/policy/middleware.go`; `internal/server/sessions.go`; `mcp.session.refused` event; `sessions_test.go`, `middleware_test.go` | Gateway | Multi-tenant row-level isolation is roadmap (#139) | `go test ./internal/server/... ./internal/policy/...` |
| IAM-9 | Registered agent version/digest/ownership and workload attestation (`client_id`, verified mTLS workload identity, DPoP key); suspended/retired/unregistered/altered agents fail before policy evaluation | `agent_registry` table (migration `0009_agent_registry`), `mcp-gateway agents`, `internal/attestation/`, `internal/oauth/agent_registry.go`, `internal/policy/agents.go`, `internal/server/mcp.go`; events `agent.registered/updated/suspended/retired`, `mcp.agent.denied`, access events include version/digest; tests `internal/attestation/attestation_test.go`, `internal/oauth/agent_registry_test.go`, `internal/policy/agents_test.go`, `cmd/gateway/agents_test.go`; docs `agent-registry.md` | Gateway + customer workload identity issuer/admission for image identity | Running image digest is bound through cluster/workload identity (gateway records/validates metadata, does not inspect Pods); one active identity per agent; connector allowlist enforcement awaits connector registry (#119–#136) | `mcp-gateway agents`; `go test ./internal/attestation/... ./internal/oauth/... ./internal/policy/... ./cmd/gateway/...` |

### 2. Least privilege, authorization, and data minimization

| ID | Control / claim | Gateway evidence | Responsibility | Gaps / roadmap | Verify |
| --- | --- | --- | --- | --- | --- |
| AUTH-1 | Default-deny MCP methods; `tools/call` goes through policy | `internal/server/mcp.go`; `mcp.method.denied` event; `internal/server/mcp_test.go`, `observability_test.go` | Gateway | Connector APIs/databases beyond MCP tools are planned (#119–#136) | `go test ./internal/server/...` |
| AUTH-2 | Deny-override RBAC/ABAC on tools (scopes, roles, arguments, conditions); unknown/ambiguous JSON refused | `internal/policy/policy.go`, `condition.go`, `arguments.go`; `internal/guardrails/strictjson.go`; `policy_test.go`, `arguments_test.go`, `fuzz_test.go` | Gateway + customer policy authors | Conditions/limits apply to tools today, not arbitrary API/database operations (#121, #149) | `go test ./internal/policy/...`; `mcp-gateway -check-policy ...` |
| AUTH-3 | Per-tool rate limiting and bounded payloads | `internal/guardrails/ratelimit.go`, `jsonrpc.go`; `internal/server/mcp_test.go`; `docs/reference.md#rate-limits` | Gateway + operator capacity | Shared PostgreSQL limiter for replicas; `Redis` not needed; per-connector quotas roadmap (#160) | `go test ./internal/guardrails/... ./internal/server/...` |
| AUTH-4 | Agents only see approved/reviewed tool definitions and instructions | `internal/tools/approved.go`, `internal/server/toollist.go`; `mcp.tool.changed`, `mcp.instructions.changed` events; `approvedtools_test.go`, `toollist_test.go` | Gateway + customer review process | Content-level tool-poisoning scanning roadmap (#166) | `go test ./internal/tools/... ./internal/server/...` |
| AUTH-5 | Result redaction/hiding and trace redaction reduce sensitive data exposure | `internal/guardrails/redact.go`, `hide.go`, `scrub.go`; `docs/reference.md`; `redact_test.go`, `hide_test.go` | Gateway + customer result policies | Connector-level masking/DLP roadmap (#132); approved tools do not inspect result content for prompt injection (#166) | `go test ./internal/guardrails/...` |
| AUTH-6 | Least-privilege review input: unused permissions report | `cmd/gateway/permissions.go`; `permissions_test.go`; `docs/reference.md#unused-permissions` | Customer security reviewers | Formal access-review workflow/report roadmap (#135); report depends on audit retention coverage | `mcp-gateway permissions -since 2160h` |

### 3. Human oversight and approvals

| ID | Control / claim | Gateway evidence | Responsibility | Gaps / roadmap | Verify |
| --- | --- | --- | --- | --- | --- |
| OVR-1 | A person must approve each agent/client; approval is recorded before codes are issued | `internal/oauth/service.go`; `oauth.authorize.approved`; audit must succeed before code is stored; `consent_test.go`, `service_test.go` | Customer approves; gateway records | No separate four-eyes approval for policy changes (#148); no structured human-oversight record (#174) | `go test ./internal/oauth/...`; `mcp-gateway audit -type oauth.authorize.approved` |
| OVR-2 | Company login / ID-JAG rules can replace manual approval by policy | `internal/oauth/company.go`, `company_access.go`; `oauth.company_access.granted`; `company_*.go` tests | Customer IdP + policy owner | Risk-tiered/tool-specific approval and approval inbox (#131, #141); break-glass dual approval (#144) | `go test ./internal/oauth/...` |
| OVR-3 | Sessions can be listed and ended immediately; ending writes an audit event | `cmd/gateway/sessions.go`, `internal/store/postgres/sessions.go`; `oauth.session.ended`; `sessions_test.go` | Customer incident responder | No built-in break-glass workflow (#144) or ticket integration (#173) | `mcp-gateway sessions -end ...`; `go test ./cmd/gateway ./internal/store/postgres` |
| OVR-4 | Trial mode is visible and does not silently become enforcement | `GATEWAY_TRIAL_MODE` default false; warning log/UI; metric `gateway_trial_mode`; `internal/server/trial_test.go` | Customer operator | Trial mode intentionally lets calls through; alert on `gateway_trial_mode == 1` | `go test ./internal/server/...`; metric check |
| OVR-5 | EU AI Act human-oversight/logging support | Approval records, audit chain, approved tools, session revocation, `docs/owasp-mcp-top-10.md`, this matrix | Customer deployer/provider; gateway supports evidence | Human-oversight evidence records (#174), connector approval workflow (#131), compliance bundles (#154), legal mapping review | `go test ./internal/oauth/...`; audit evidence below |

### 4. Logging, monitoring, and traceability

| ID | Control / claim | Gateway evidence | Responsibility | Gaps / roadmap | Verify |
| --- | --- | --- | --- | --- | --- |
| LOG-1 | Every OAuth decision and MCP tool attempt/decision emits a structured event | `internal/oauth/`, `internal/server/`, `internal/audit/`; event list above; audit is encrypted before persistence | Gateway | Connector/API/database access events roadmap (#122); SIEM-specific presets (#158) | `go test ./internal/...`; `mcp-gateway audit -since 24h` |
| LOG-2 | Audit records contain no plaintext secrets or unredacted sensitive payloads by default | `internal/audit/audit.go`, `internal/guardrails/redact.go`, `scrub.go`; `audit_test.go`, `postgres_integration_test.go` (ciphertext plaintext assertions) | Gateway | Optional approved full-payload capture is not implemented; DLP/masking (#132); do not send raw payloads to logs | `go test ./internal/audit/... ./internal/store/postgres/...` |
| LOG-3 | Access logs/traces/metrics are bounded and do not include tokens or arguments | `internal/observability/`; `middleware_test.go`, `scrub_test.go`, `observability_test.go`; `docs/reference.md#prometheus-metrics` | Gateway + customer telemetry stack | OTel backend retention/access is customer-owned; SIEM correlation export (#133/#158) | `go test ./internal/observability/... ./internal/guardrails/...` |
| LOG-4 | Audit records can be checked for gaps/change and tied to gateway logs | `cmd/gateway/audit.go`, `internal/audit/chain.go`, `verify.go`; `audit -verify -log`; `audit_chain_test.go`, `verify_test.go` | Gateway + customer keeps logs | WORM streaming archive with checkpoints (#172); external WORM example (#35 in P1) | `mcp-gateway audit -verify -log gateway.log` |
| LOG-5 | OCSF/OpenTelemetry export for SIEM correlation | Partial: OTLP traces and structured logs exist; generic OCSF/OTel audit event export is planned | Gateway roadmap | Open issues #133 and #158 | See issue #133 |

### 5. Encryption and key management

| ID | Control / claim | Gateway evidence | Responsibility | Gaps / roadmap | Verify |
| --- | --- | --- | --- | --- | --- |
| CRY-1 | Audit trace data is encrypted at rest with AES-256-GCM envelope encryption | `internal/crypto/envelope/`, `internal/audit/audit.go`; per-record DEK, random nonce, canonical AAD; `envelope_test.go`, `audit_test.go`, `postgres_integration_test.go` | Gateway + customer DB/storage encryption | Key rotation is supported via `GATEWAY_TRACE_OTHER_KEYS`; customer manages backups/KMS policies | `go test ./internal/crypto/envelope/... ./internal/audit/...` |
| CRY-2 | Production audit KEK may stay in AWS KMS | `GATEWAY_TRACE_KMS_KEY`; `internal/crypto/awskms/`; `docs/reference.md#the-audit-key-in-aws-kms` | Customer AWS account/KMS policy | HSM/CloudHSM signing option and FIPS profile roadmap (#143); customer-managed/external key patterns in P1 #37 | `go test ./internal/crypto/awskms/...`; KMS key policy review |
| CRY-3 | Token signing keys can rotate with overlap; only accepted keys validate tokens | `GATEWAY_JWT_PRIVATE_KEY`, `GATEWAY_JWT_OTHER_KEYS`; `internal/oauth/jwt_test.go` (`TestJWTKeyReplacement`) | Customer operator | KMS/HSM-backed JWT signing (#108, #143); rotation runbook (#142) | `go test ./internal/oauth/...`; `docs/reference.md#replace-the-keys` |
| CRY-4 | Token/session secrets are stored hashed, never plaintext | `oauth_auth_codes`, `oauth_refresh_tokens` store hashes; client secret hashes in `GATEWAY_COMPANY_ACCESS`; approver passwords bcrypt; `cmd/gateway/hashpassword.go`, `new-client-secret` | Gateway + customer secret provisioning | OAuth client secrets in env/DB must be managed by customer; credential broker/leases (#125–#130) not implemented | `go test ./internal/store/... ./internal/oauth/...` |
| CRY-5 | Transport security: upstream TLS 1.2+; optional direct TLS listener and verified client certificates | `internal/server/mcp.go` (upstream min TLS 1.2), `server.go` (`GATEWAY_TLS_*`), `tls_test.go`; deployment/IaC uses HTTPS-only ALB/WAF | Customer ingress/TLS + gateway | FIPS-validated TLS/crypto mode (#143); SPIFFE/mTLS service identity (#140); customer must configure TLS correctly | `go test ./internal/server/...`; `terraform validate`; TLS scan by customer |

### 6. Tamper-evident audit and retention

| ID | Control / claim | Gateway evidence | Responsibility | Gaps / roadmap | Verify |
| --- | --- | --- | --- | --- | --- |
| AUD-1 | Audit rows cannot be updated, deleted, or truncated through normal SQL | PostgreSQL triggers in `migrations/0001_initial_schema.up.sql`; asserted in `postgres_integration_test.go` | Gateway + customer DB role administration | A DB superuser/administrator can disable triggers; verification detects gaps/changes but not prevention against superuser | `go test ./internal/store/postgres/...` (with `GATEWAY_TEST_DATABASE_URL`) |
| AUD-2 | Audit chain detects missing/reordered/modified records; log comparison detects cut-off tail | `internal/audit/chain.go`, `verify.go`; `cmd/gateway/audit.go`; `chain_test.go`, `verify_test.go` | Gateway + customer log retention | Hourly integrity alerting is deployment-dependent (P3 platform issue #28); WORM archive pipeline (#35/#172) | `mcp-gateway audit -verify -log ...` |
| AUD-3 | Old audit records can be archived encrypted and deleted only with matching encrypted copies | `cmd/gateway/archive.go`, `internal/audit/archive.go`; `archive_test.go`, `postgres/archive_test.go`; `docs/reference.md` | Customer operator | External S3 Object Lock/WORM archive and checkpoints (#35, #172); legal-hold/privacy-erasure workflow (#152) | `mcp-gateway archive ...`; `mcp-gateway audit -archive ...` |
| AUD-4 | Retention/deletion policy is explicit and auditable | Partial: operator runs archive manually; logs/metrics retention depends on deployment | Customer | Automated retention modes, legal hold, erasure (#152); connector audit retention (#123); per-tenant isolation (#139) | See issues #123/#152 |
| AUD-5 | Audit events are isolated between tenants | Not implemented: current deployment is effectively single-tenant | Gateway roadmap | Per-tenant rows, KMS encryption context, PostgreSQL RLS (#139) | See issue #139 |

### 7. Incident response and revocation

| ID | Control / claim | Gateway evidence | Responsibility | Gaps / roadmap | Verify |
| --- | --- | --- | --- | --- | --- |
| IR-1 | Documented runbook for a misbehaving agent | `docs/runbook.md` | Customer + gateway docs | Break-glass with dual approval (#144); ticket/incident integration (#173) | Review docs; tabletop exercise |
| IR-2 | Emergency session termination invalidates access tokens already issued | `mcp-gateway sessions -end`; `audit_events` gets `oauth.session.ended`; `postgres/sessions_test.go` | Customer incident responder | Secret/credential rotation runbook (#142); revocation of connector leases (#130) | `mcp-gateway sessions -end -agent ...`; `go test ./internal/store/postgres/...` |
| IR-3 | Token replay/theft is detected and family revoked | `oauth.refresh_token.reuse`, `oauth.auth_code.replay`; family revocation; `service_test.go`, `middleware_test.go` | Gateway | Alerting/SIEM delivery must be configured by customer | `go test ./internal/oauth/... ./internal/policy/...`; alert on audit events |
| IR-4 | Security issue intake and coordinated disclosure | `SECURITY.md`; GitHub Private Vulnerability Reporting; documented response targets | Maintainers | Formal CVE/SLA and external penetration test program (#171, and P4 #58) | `SECURITY.md` |

### 8. Privacy, data retention, and data handling

| ID | Control / claim | Gateway evidence | Responsibility | Gaps / roadmap | Verify |
| --- | --- | --- | --- | --- | --- |
| DAT-1 | Sensitive argument/result fields can be redacted, masked, hashed, or hidden before logging/proxying | `internal/guardrails/redact.go`, `hide.go`, `scrub.go`; `docs/reference.md`; `redact_test.go`, `hide_test.go` | Customer policy authors + gateway | DLP/classification-aware masking roadmap (#132); not a substitute for data minimization in the MCP server | `go test ./internal/guardrails/...`; inspect policy `mask`/`hideInResult` |
| DAT-2 | No plaintext prompts/payloads are stored in the audit database | Encrypted `audit_events`; redaction occurs before recording; integration test asserts ciphertext lacks plaintext | Gateway | Full-payload audit option not implemented; customer must avoid sending PII in tool descriptions/logs | `go test ./internal/audit/... ./internal/store/postgres/...` |
| DAT-3 | Retention/erasure/legal hold can be applied per requirement | Partial: manual encrypted archive export; no built-in lifecycle/erasure | Customer | Retention policies/legal hold/erasure (#152); automated WORM pipeline (#172) | See issues #152/#172 |
| DAT-4 | Customer data processing, notices, DPIA, and subprocessors | Not a gateway feature | Customer | Documented in customer trust center (P3 issue #63); compliance evidence bundles (#154) | Customer legal/privacy review |

### 9. Vulnerability management, supply chain, and assurance

| ID | Control / claim | Gateway evidence | Responsibility | Gaps / roadmap | Verify |
| --- | --- | --- | --- | --- | --- |
| SUP-1 | CI enforces formatting, vet, tests with race detector, lint, secret scanning, CodeQL, govulncheck | `.github/workflows/ci.yml`, `.golangci.yml`, `Makefile`, `scripts/`; all checks shown in PR history | Maintainers | No formal severity-based patch SLA yet (#58 in P4 repo); Dependabot/Renovate automation not complete | GitHub Actions status; `go test -race ./...`; `govulncheck ./...` |
| SUP-2 | Release artifacts include SBOM/checksums and reproducible-build checks | `docs/check-a-release.md`, release workflow/scripts, signed release assets | Maintainers + customer verifies downloads | Reproducible image builds/SLSA/offline signed policy bundles roadmap (#57 in P4 repo); license attribution checks (#59 in P4) | Follow `docs/check-a-release.md` |
| SUP-3 | Container/runtime hardening | `Dockerfile` (distroless, non-root 65532, read-only root), `deploy/terraform/` (private subnets, KMS-encrypted logs/RDS, WAF/HTTPS), Helm securityContext | Gateway + customer platform | Customer must run image scanning, runtime policy, network egress controls; external pen test (#171); FIPS (#143) | `docker image inspect`; `terraform validate`; CI `chart` job |
| SUP-4 | Independent security review / penetration test | Not yet completed | Maintainers + customer procurement | External review/pen-test program (#171; earlier #115); publish redacted summary when done | See issue #171 |

### 10. AI governance and protocol-specific controls

| ID | Control / claim | Gateway evidence | Responsibility | Gaps / roadmap | Verify |
| --- | --- | --- | --- | --- | --- |
| AI-1 | Tools are reviewed and pinned; changed tool definitions/instructions are withheld | `GATEWAY_TOOLS_PATH`, `approvedTools`, `mcp-gateway tools`; events `mcp.tool.changed`, `mcp.instructions.changed`; tests `approvedtools_test.go` | Customer reviews/pins; gateway enforces | Hidden-content/tool-poisoning scanning (#166); resources/prompts not forwarded; human approval of tools is a customer workflow | `mcp-gateway tools ...`; `go test ./internal/tools/...` |
| AI-2 | MCP methods are allowlisted; unsupported methods/resources/prompts refused | `internal/server/mcp.go`; `mcp.method.denied`; `allowedLifecycleMethods`; docs `docs/owasp-mcp-top-10.md` | Gateway | Safe support for resources/prompts/sampling/elicitation (#167) | `go test ./internal/server/...` |
| AI-3 | Lethal-trifecta / multi-step injection risk across tools | Not implemented: per-call policy only | Gateway roadmap | Taint tracking (#164); shadow MCP discovery (#165); tool-poisoning scanning (#166) | See issues #164–#166 |
| AI-4 | Model/router neutrality: authorization is model-independent | `internal/policy/` and `internal/server/` enforce identity/policy/credentials/audit without relying on model metadata; see `docs/owasp-mcp-top-10.md` | Gateway | Formal neutrality assurance/tests (#169); model-specific prompt guardrails are out of scope | `go test ./internal/policy/... ./internal/server/...` |
| AI-5 | EU AI Act record-keeping/human-oversight/logging support for high-risk AI systems | Approval events, human sign-in records, encrypted audit chain, session termination, this matrix | Customer deployer/provider assessment; gateway supports evidence | EU AI Act obligations are staged (see Art. 113 and current guidance); gateway cannot establish legal compliance. Build human-oversight evidence (#174), compliance bundles (#154), control mapping maintenance; legal review required | Review with counsel; evidence via audit and `docs/sender-constrained-tokens.md`/`reference.md` |

## Framework crosswalk (indicative)

This table points from common framework themes to gateway evidence and remaining work. It is not a complete control set and does not cover customer-owned controls.

| Framework / theme | Gateway evidence that may support the control | Typical customer-owned evidence | Known gaps / roadmap |
| --- | --- | --- | --- |
| **SOC 2** CC6 (logical access), CC7 (monitoring), CC8 (change) | PKCE/OAuth 2.1, DPoP/mTLS, policy engine, approvals, audit chain, CI change checks, `SECURITY.md` | IdP MFA/joiner-mover-leaver, RBAC approvals, SIEM alerting, change tickets, vulnerability SLAs | Per-tenant isolation (#139), policy versioning/four-eyes (#148), pen test (#171), formal change policy/SLAs (#58) |
| **ISO/IEC 27001** access, cryptography, logging, incident, supplier | Access control and policy tests, key rotation, encrypted audit, `docs/runbook.md`, CI/supply-chain checks | ISMS scope/risk treatment, asset inventory, HR security, supplier assessments, DR exercises | Asset/data inventory (#155), external audit/pen test (#171), supplier assurance docs (#63) |
| **ISO/IEC 42001** AI management | Tool approval/pinning, human approvals, audit trail, model-neutral policy enforcement, this mapping | AI policy, role allocation, impact assessments, model/data governance | High-risk approval workflow (#131), human-oversight evidence (#174), AI impact/risk process is customer-owned |
| **HIPAA Security Rule** §164.312(a)/(b)/(c)/(d) (technical safeguards) | Unique identity/agent binding, policy authorization, redaction, encrypted audit, session revocation, TLS to upstream | BAAs, risk analysis, facility/device/workstation controls, workforce training, contingency plan | Connector/DLP controls (#132/#149), retention/legal hold (#152), customer BAA/risk analysis |
| **PCI DSS v4** access control, authentication, logging, key management | Scoped bearer tokens, DPoP/mTLS, deny-by-default policy, audit chain, KMS/KEK rotation, container hardening | Cardholder data scope/CDE, network segmentation, ASV scans, QSA assessment, SIEM monitoring | Formal key/cert rotation runbooks (#142), vulnerability SLAs (#58), external pen test (#171) |
| **NIST AI RMF** Govern/Map/Measure/Manage | Human approvals, tool inventory via approved tools, policy simulation/testing patterns, audit evidence, OWASP MCP mapping doc | AI inventory/context, stakeholder engagement, continuous monitoring, model evaluation | Shadow MCP discovery (#165), taint tracking (#164), anomaly detection (#156), model neutrality audit (#169) |
| **OWASP MCP Top 10** | Mapped explicitly in `docs/owasp-mcp-top-10.md` with tests and gaps | Deployment-specific threat model and operator controls | Shadow MCP (#165), tool-poisoning scanning (#166), resources/prompts (#167) |
| **EU AI Act** (record-keeping Art. 12, human oversight Art. 14, logging/retention Art. 19, deployer obligations Art. 26 — indicative) | Approval records, audit trail/integrity, session revocation, approved tool definitions, sender-constrained tokens, policy docs | Legal classification, conformity assessment, technical documentation, QMS, deployed-system monitoring, DPIA, fundamental-rights impact assessment where required | Gateway is not a compliance product: human-oversight evidence (#174), compliance bundles (#154), connector approvals (#131), retention/erasure (#152), legal review required; verify current timelines |

## Responsibility split

**Gateway maintains:** OAuth/OIDC protocol handling, token/policy enforcement, MCP proxying and method allowlist, tool/tool-definition checks, redaction before audit, encrypted append-only audit storage, audit-chain verification/export commands, session/refresh revocation, sender-constrained token enforcement, test/contract/lint/CI controls, security documentation and issue tracking.

**Customer/operator provides:** identity provider and MFA, approver staffing and separation of duties, policy authoring/approval, secret/KMS/HSM key management and access, TLS ingress/WAF/DNS and certificate lifecycle, database HA/backups/encryption/access roles, network/egress controls, SIEM/log/metrics retention and alerting, vulnerability management/patching timelines for their deployment, incident response execution, data classification/DPIA/privacy notices, legal/compliance assessments, and any connector/credential broker infrastructure not yet in this repository.

## Open gaps and roadmap issues

The following issues track gaps listed in this matrix. Update this section and the rows above when they are closed:

- Connector registry, policy, audit, credential lease, idempotency, approval, masking, SIEM export, admin CLI, access review: [#119](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/119)–[#136](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/136)
- Per-tenant isolation and RLS: [#139](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/139)
- HSM/FIPS signing: [#143](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/143); KMS-backed signing: [#108](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/108)
- Secret/credential rotation and emergency revocation runbook: [#142](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/142)
- Break-glass dual approval: [#144](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/144)
- Policy simulator/replay, versioning/four-eyes/rollback: [#147](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/147), [#148](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/148)
- Data retention, legal hold, privacy erasure: [#152](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/152)
- Compliance evidence bundles: [#154](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/154)
- Data lineage/access graph, anomaly detection, forensic replay: [#155](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/155), [#156](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/156), [#157](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/157)
- SIEM presets and OCSF/OTel export: [#133](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/133), [#158](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/158)
- Migration/rollback and HA/DR: [#162](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/162), [#163](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/163) (dependency failure behavior is documented in [failure-modes.md](failure-modes.md))
- Lethal trifecta, shadow MCP, tool-poisoning scanning, resources/prompts, session isolation, model neutrality: [#164](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/164)–[#169](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/169)
- External penetration test/red-team program: [#171](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/171)
- Human-oversight evidence for EU AI Act: [#174](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/174)
- SDKs/Terraform provider, signed usage metering: [#175](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/175), [#176](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/176)
- Platform/infra companions: Project 3 EKS platform issues [#41](https://github.com/kpdagrt22/eks-gitops-platform-blueprint/issues/41)–[#63](https://github.com/kpdagrt22/eks-gitops-platform-blueprint/issues/63); Project 4 runtime hardening issues [#48](https://github.com/kpdagrt22/k8s-runtime-supplychain-hardening/issues/48)–[#60](https://github.com/kpdagrt22/k8s-runtime-supplychain-hardening/issues/60); Project 1 landing zone issues [#34](https://github.com/kpdagrt22/aws-zero-trust-landing-zone-tf/issues/34)–[#38](https://github.com/kpdagrt22/aws-zero-trust-landing-zone-tf/issues/38)

## Maintenance and review

- **Owner:** repository maintainers; security reviewer signs off changes to claims or evidence.
- **When to update:** any change to authentication/token behavior, policy semantics, audit event names/schema, encryption/key management, migration, CI security checks, or supported deployment; before a customer security questionnaire or audit evidence request.
- **Review cadence:** at least every release and before any customer claim about compliance. Remove claims that cannot be reproduced with the commands and sources above.
- **Rule:** if a control is not implemented and tested, mark it **Partial** or **Customer**, link the open issue, and do not describe it as a gateway capability.

## References

- [API, configuration and observability reference](reference.md)
- [Architecture and threat model](architecture.md)
- [The gateway and the OWASP MCP Top 10](owasp-mcp-top-10.md)
- [Sender-constrained tokens (DPoP and mTLS)](sender-constrained-tokens.md)
- [Agent registry and workload attestation](agent-registry.md)
- [Fail-open and fail-closed behavior](failure-modes.md)
- [Runbook: an agent does something wrong](runbook.md)
- [Security policy](../SECURITY.md)
- [Check a release](check-a-release.md)
- [OpenAPI contract](../api/openapi.yaml)
