# MCP OAuth 2.1 Security Gateway

**Decide which agent may call which MCP tool, with which arguments, and keep an encrypted audit trail.**

A Go gateway that sits between AI agents and your MCP servers. Agents get short-lived tokens instead of a shared API key, each tool call is checked against a policy file, and one stolen refresh token shuts down the whole session.

[![CI](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

> **Status: a tested lab project, not ready for production.** Nobody outside has reviewed it yet. Read [the limitations](#limitations) before you expose it to a network.

## Try it

You need Docker with Compose v2, nothing else. No ports are opened and nothing is stored.

```bash
git clone https://github.com/kpdagrt22/mcp-oauth21-security-gateway.git
cd mcp-oauth21-security-gateway
docker compose -f demo/compose.yaml up --build --exit-code-from demo
```

```text
MCP OAuth 2.1 gateway demo: agent "support-triage", tenant "acme-dev"
  Someone asks for a token without signing in  403 DENIED
  An approver signs in and approves the agent  tokens issued
  Reads a ticket of its own tenant             200 ALLOWED
  Reads a ticket of another tenant             403 DENIED
  Issues a refund it has no permission for     403 DENIED
  Refreshes its session                        refresh token rotated
  A thief replays the old refresh token        400 REJECTED
  The whole session is now revoked             401 for every token in it
```

The client and the MCP server in the demo are small stand-ins. The gateway, its policy engine and its database are the real thing.

Clean up with `docker compose -f demo/compose.yaml down`.

Next, put it in front of a real server: [a browser that may only open approved pages](examples/playwright/README.md), or [GitHub, limited to one repository](examples/github/README.md). For your own server, [the first two weeks](docs/first-two-weeks.md) lead you from a trial that blocks nothing to full protection.

## Install

- **Container image** (amd64 and arm64): `ghcr.io/kpdagrt22/mcp-oauth21-security-gateway:0.5.0`
- **Kubernetes:** a [Helm chart](deploy/helm/mcp-oauth21-security-gateway/README.md)
- **Binaries** for Linux, macOS and Windows: [releases](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/releases)

Each release is signed. This checks that the image was built from this repository:

```bash
repo=kpdagrt22/mcp-oauth21-security-gateway
gh attestation verify oci://ghcr.io/$repo:0.5.0 --repo $repo --signer-workflow $repo/.github/workflows/release.yml
```

[Check a release](docs/check-a-release.md) has the commands for the other files, for the list of components, and for building the same binary yourself.

The gateway needs PostgreSQL, a policy file and a few [settings](docs/reference.md#configuration). [Development](docs/development.md) has a complete local setup.

## The policy behind it

Tools are denied unless a rule allows them, and a matching deny always wins. This rule from [`configs/policy.example.json`](configs/policy.example.json) lets an agent read tickets only for its own tenant:

```json
{
  "id": "allow-same-tenant-support",
  "effect": "allow",
  "roles": ["support-agent"],
  "when": {
    "attribute": "agent.attributes.tenant",
    "operator": "equals",
    "valueFrom": "arguments.tenant"
  }
}
```

(Shortened: the full rule also checks the agent's clearance.)

## What it does

- **A person approves each agent.** Nobody gets a token until a listed approver signs in and approves that agent, with their [company login](docs/reference.md#company-login) (OpenID Connect) or a password. Or let your identity provider decide who may use which agent, with [company access](docs/reference.md#company-access) (Enterprise-Managed Authorization).
- **Tokens bound to one agent and one server.** OAuth 2.1 with PKCE `S256`, RFC 8707 audience checks and Ed25519-signed JWTs that expire after 15 minutes.
- **Sender-constrained tokens for high-assurance clients.** Optional DPoP (RFC 9449) and mTLS certificate-bound tokens (RFC 8705), per client, per MCP server or globally, so a stolen token cannot be replayed without the client's key or certificate. See [Sender-constrained tokens](docs/sender-constrained-tokens.md).
- **Registered agents and workload attestation.** Optional agent registry with owner, version, approved image digest, review expiry, status (`active`/`suspended`/`retired`) and configurable attestation evidence (`client_id`, verified mTLS workload identity, DPoP key fingerprint), enforced at token issuance and before tool policy evaluation. See [Agent registry](docs/agent-registry.md).
- **Stolen refresh tokens stop working.** Every refresh rotates the token. Reusing an old one revokes the whole session, including access tokens already issued.
- **An emergency stop.** [One command](docs/runbook.md) ends the sessions of an agent at once, including access tokens already issued.
- **Works with existing MCP clients.** Claude Code and the official TypeScript SDK find the sign-in page and connect. See [Connect an MCP client](docs/connect-a-client.md).
- **One gateway for several MCP servers.** [Each one](docs/reference.md#several-mcp-servers) has its own address, policy and limits, and a token for one is refused at the others.
- **Policy per tool.** Scopes, roles, conditions on the arguments, rate limits, and fields of the result that agents do not get.
- **Try it on a running system.** In [trial mode](docs/reference.md#trial-mode), nothing is blocked, and you see what the policy would refuse.
- **Tools cannot change behind your back.** If the MCP server changes a tool after somebody [approved it](docs/reference.md#approved-tools), agents can neither see nor call it.
- **An audit trail you can keep.** Calls are redacted, encrypted with AES-256-GCM and written to PostgreSQL, where triggers block updates and deletes. [One command](docs/reference.md#read-the-audit-trail) reads and exports it, [another one](docs/reference.md#check-that-nothing-is-missing) finds missing or changed records, and each decision is also a log line for your SIEM.
- **Fast.** It adds [less than a millisecond](docs/performance.md) to a call, with the audit record already on the disk. CI measures that for every change.
- **Observable.** OpenTelemetry traces and a separate Prometheus listener, with no tokens or arguments in labels.

## Limitations

- **You decide which clients may connect.** Claude Code and VS Code need [one line](docs/connect-a-client.md) in the settings, others a row in the database. Clients that only support dynamic registration cannot connect.
- **Tools only.** Resources, prompts and other MCP methods are refused.
- **One answer per request.** Progress updates and requests from the server to the client are dropped.
- **The key that signs tokens comes from an environment variable.** Only the audit key can stay in [AWS KMS](docs/reference.md#the-audit-key-in-aws-kms).

Need more than this? See [how it compares with other MCP gateways](docs/comparison.md), including when not to use it.

## Documentation

- [The first two weeks: from a trial to full protection](docs/first-two-weeks.md)
- [Connect an MCP client](docs/connect-a-client.md)
- [Sender-constrained tokens: DPoP and mTLS](docs/sender-constrained-tokens.md)
- [Agent registry and workload attestation](docs/agent-registry.md)
- [The gateway and the OWASP MCP Top 10](docs/owasp-mcp-top-10.md): each risk, the test for each protection, and what is not covered
- [How fast is the gateway?](docs/performance.md), and how to measure it
- [Architecture and threat model](docs/architecture.md), with the decision records
- [API, configuration and observability reference](docs/reference.md)
- [Compliance control mapping and audit evidence matrix](docs/compliance-controls.md)
- [Fail-open and fail-closed behavior during dependency outages](docs/failure-modes.md)
- [Runbook: an agent does something wrong](docs/runbook.md)
- [Development: step-by-step `curl` flow, tests and CI](docs/development.md)
- [Deploying on Kubernetes with Helm](deploy/helm/mcp-oauth21-security-gateway/README.md)
- [Deploying on AWS with Terraform](docs/deploy-aws.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [Reporting a vulnerability](SECURITY.md)

## License

[Apache License 2.0](LICENSE)
