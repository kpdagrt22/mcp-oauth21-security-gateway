# Choosing an MCP gateway

Several open-source gateways are larger and more mature than this one. This page helps you pick, even if the answer is another project.

Checked on 23 December 2026 against each project's own documentation. Something wrong or out of date? Please [open an issue](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/new/choose).

## Use something else if

- **You need it in production now.** This is a lab project with one maintainer, and nobody outside has reviewed it.
- **You want one address for all your MCP servers,** with their tools in one list. Here [each server has its own address](reference.md#several-mcp-servers), and without [company access](reference.md#company-access), somebody approves an agent for each one.
- **You need prompts, resources or stdio servers.** Only tools over HTTP pass through.
- **You have several identity providers,** or one that does not support Enterprise-Managed Authorization, and it should decide who may use which server. Here, [one provider](reference.md#company-access) that supports it can decide. With any other one, a person approves each client.

## Consider this one if

- **You have no identity provider** and still want an approval step, short-lived tokens and session revocation. They are built in.
- **You want rules on tool arguments in a small JSON file,** for example "only tickets of its own tenant".
- **You want an audit trail that is encrypted per record** and that the database refuses to change.
- **You want to read the whole thing.** It is a small Go codebase, useful for learning how OAuth 2.1 and MCP fit together.

## Side by side

| | This gateway | [agentgateway](https://github.com/agentgateway/agentgateway) | [Agent Router](https://github.com/theagentrouter/agent-router) (was Envoy AI Gateway) | [ContextForge](https://github.com/IBM/mcp-context-forge) | [MCP Gateway & Registry](https://github.com/agentic-community/mcp-gateway-registry) |
| --- | --- | --- | --- | --- | --- |
| **Best for** | A few MCP servers, learning, small setups | MCP, agent and model traffic in one proxy | Teams already on Envoy Gateway | Many servers, with a registry and admin UI | Organizations with many servers and an identity provider |
| **Scope** | Tools of the servers in a file | Many servers, models, agents | Many servers, models | Many servers, agents, REST and gRPC | Many servers, agents, skills |
| **Sign-in** | Built in: company login or passwords, or your identity provider decides | [Checks tokens from your authorization server](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/authorization/mcp-authz.md) | [Checks tokens from your authorization server](https://aigateway.envoyproxy.io/docs/capabilities/mcp/) | [Own accounts, or single sign-on](https://ibm.github.io/mcp-context-forge/manage/sso/) | [Your identity provider](https://github.com/agentic-community/mcp-gateway-registry#readme) |
| **Rules on tool arguments** | Yes, JSON policy | [Yes, CEL guardrails](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/authorization/mcp-authz.md) | [Yes, CEL](https://aigateway.envoyproxy.io/docs/capabilities/mcp/) | [Through plugins](https://ibm.github.io/mcp-context-forge/architecture/security-features/) | [Documented per server, method and tool](https://github.com/agentic-community/mcp-gateway-registry/blob/main/docs/scopes.md) |
| **Written in** | Go | Rust | Go | Python | Python |

Two more you may come across:

- [Microsoft MCP Gateway](https://github.com/microsoft/mcp-gateway) runs and routes MCP servers on Kubernetes, with Entra ID.
- [Docker MCP Gateway](https://github.com/docker/mcp-gateway) runs MCP servers in containers on your machine. Its repository is archived.
