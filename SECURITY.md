# Security Policy

For a traceable map from implemented controls to audit evidence, tests, commands, customer responsibilities and known gaps, see [Compliance control mapping and audit evidence matrix](docs/compliance-controls.md). It supports audit evidence; it is not a compliance certification.

## Supported Versions

This repository is under active development. Security fixes are applied to `main` and shipped in the next release; older releases and downstream forks are not supported.

| Version | Supported |
| --- | --- |
| `main` and the latest release | :white_check_mark: |
| Older releases / forks | :x: |

## Reporting a Vulnerability

**Do not open a public issue, discussion, or pull request for suspected vulnerabilities.**

Report privately through GitHub Private Vulnerability Reporting:

1. Open the repository's **Security** tab and select **Report a vulnerability**:
   <https://github.com/kpdagrt22/mcp-oauth21-security-gateway/security/advisories/new>
2. Include the affected component, reproduction steps or proof of concept, potential impact, and any suggested remediation.

Please redact credentials, OAuth tokens, authorization codes, refresh tokens, database URLs, signing keys, and any personal or customer data. If a credential or token may have been exposed, revoke or rotate it immediately before sharing details.

### What to Expect

- Acknowledgement within **3 business days**.
- Initial triage and severity assessment within **7 business days**.
- Coordinated disclosure after a fix or mitigation is available. We will credit reporters who wish to be acknowledged.
- No bug bounty or monetary compensation is currently offered.

## Scope

**In scope:** Go source code, HTTP handlers, OAuth 2.1 / PKCE flows, token and session handling, MCP JSON-RPC proxying, tool policy enforcement, OpenTelemetry tracing and Prometheus metrics, Terraform deployment configuration under `deploy/terraform/`, Docker/Compose configuration, CI workflows, and documentation maintained in this repository.

**Out of scope:** Vulnerabilities in GitHub, Docker, PostgreSQL, or other third-party services; findings requiring compromised credentials or prior host access; social engineering; and denial-of-service testing against real deployments.

## Secrets and Credential Hygiene

- No static cloud credentials, OAuth client secrets, refresh tokens, JWT signing keys, or database passwords may be committed to this repository.
- Values in `docker-compose.yml` are clearly marked non-secret local-development placeholders and must never be reused in any deployed environment.
- Production credentials must be supplied through a secret manager or workload identity mechanism; `.env*`, local databases, and build artifacts are git-ignored.
- The gateway requires PKCE `S256`, has no implicit or password flow, stores only SHA-256 hashes of refresh tokens, and rotates them.
