# ADR-005: Clients That Describe Themselves

- **Status:** Proposed
- **Date:** 2026-12-26
- **Deciders:** @kpdagrt22

## Context

Every client needs a row in `oauth_clients`, added with SQL. That is the hardest step for new users.

The MCP specification recommends [Client ID Metadata Documents](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration#client-id-metadata-documents) instead. The client ID is an `https` address, and the document behind it names the client and its redirect URIs. Claude Code and VS Code already publish one:

- `https://claude.ai/oauth/claude-code-client-metadata`
- `https://vscode.dev/oauth/client-metadata.json`

Two things make this risky for the gateway:

- **It would fetch addresses that a stranger chooses.** `/oauth/authorize` is open to everybody who can reach it. Without limits, it could be used to reach internal services.
- **A document cannot say which agent the client is.** Today that is part of the row, and the policy depends on it.

## Decision

The operator lists the clients and the agent of each one:

```json
[{ "client_id": "https://claude.ai/oauth/claude-code-client-metadata", "agent": "support-triage" }]
```

- **The list is a new setting, `GATEWAY_CLIENTS`.** The gateway fetches only listed addresses. Any other client ID is looked up in the table, as before.
- **Scopes come from the policy.** The client gets at most the scopes of its agent, and only for this gateway.
- **An approver still signs in** for every new session, as in [ADR-004](ADR-004-approver-sign-in.md).
- **Fetching is strict.** Only `https`, no redirects, no proxy, at most 5 seconds and 64 KB. The gateway connects only to public addresses and checks this on the address it connects to, so a changed DNS answer does not help an attacker.
- **The document has to fit.** Its `client_id` equals the address exactly, it allows the code flow without a client secret, and the redirect URI of the request is in it.
- **Good documents are kept** for 5 minutes to 24 hours, depending on their cache header. If a later fetch fails because of the network, the last good one is used. Broken documents are never kept.
- **The approval page warns** if the client returns to `localhost`. Any program on that computer can claim to be Claude Code, and the document cannot prevent it.
- **Removing a client from the list, or giving it another agent, ends its sessions** at the next refresh, so after 15 minutes at the latest.

## Alternatives

- **Accept every address, and let the approver choose the agent.** The easiest to use, and what the specification has in mind for public services. But strangers would decide what the gateway fetches, and an approver would have to judge unknown clients. A gateway for a few known agents does not need that.
- **List allowed hosts instead of addresses.** Less to configure for many clients of one company, but anyone who can publish a file on such a host becomes a client.
- **Dynamic client registration.** Older clients support it, but the specification calls it deprecated, and it lets strangers write to the database.
- **A command that adds the row.** Simpler than SQL, but clients would still need a client ID that somebody types in by hand.

## Consequences

- Claude Code and VS Code connect with the address of the gateway only.
- All users of one client act as the same agent. To give people different agents, register separate client IDs in the table, as today.
- The gateway needs a way to the internet for the listed hosts. Without one, clients have to be registered in the table.
- Whoever controls the address controls the redirect URIs. List only addresses of companies that you trust.
