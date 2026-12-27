# ADR-012: Company Access Without an Approval

- **Status:** Accepted
- **Date:** 2026-12-27
- **Deciders:** @kpdagrt22

## Context

An approver has to sign in and approve each client of each person ([ADR-004](ADR-004-approver-sign-in.md), [ADR-006](ADR-006-company-login.md)). For a team that is fine. A company with hundreds of people already decides in its identity provider who may use what, and does not want a second place for it. An approval also outlives the person: when somebody leaves, the agents that they approved keep their sessions.

MCP has an extension for this, [Enterprise-Managed Authorization](https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization). The provider signs a statement about a person for one client and one gateway, an [ID-JAG](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/), and the client exchanges it for an access token.

## Decision

- **`GATEWAY_COMPANY_ACCESS` names one trusted provider,** the clients that may bring statements, and which people act as which agent. The first entry that fits counts, so that the order in the file shows who gets what.
- **The provider decides who has access, the gateway what they may do.** Each person still becomes an agent of the policy, and the policy decides about each call. Scopes in a statement can only take permissions away.
- **The client has to prove who it is,** with a secret or a signature. The draft of the standard recommends it, and without it, whoever finds a statement in a log could use it. The gateway stores only the SHA-256 of a secret. That is enough, because the gateway creates it at random with more than 200 bits.
- **A statement works once,** across all gateways. Its hash stays in the database until it expires, and it may be valid for an hour at most.
- **There is no refresh token.** When the access token expires, the client needs a new statement. So the provider decides again every 15 minutes, and that is what ends the access of somebody who leaves.
- **The new token continues the session** if it is for the same person, client, agent and MCP server. Otherwise the client would lose its session at the MCP server every 15 minutes. A session that somebody ended does not continue.
- **Refusals are in the audit trail only if the client proved who it is.** Otherwise anybody could fill the trail.
- **Approvals still work** next to it. A company can move one client after the other.

## Alternatives

- **Accept access tokens of the provider at `/mcp`.** One step less. But then the provider has to know the agents and scopes, `sessions -end` does not work, and the token of one gateway is easily good for another service.
- **Accept ID tokens** instead of ID-JAGs. Every client gets them already. They are made for the client and not for the gateway, so a client could sign its users in at places that they do not know of.
- **Ask the provider about the person with every call.** Access would end at once, but each call would wait for the provider, and nothing would work while it is down.
- **Several providers.** Two could make a statement about a person with the same email or group. Companies with several usually have one in front of them.
- **People and groups in the policy file.** The policy would then need a change whenever a team does. The settings already have the approvers and the clients.

## Consequences

- Whoever controls the provider can use every agent in the list. The company login has the same limit.
- Ending a session is not enough to keep somebody out, because their client brings a new statement. `sessions -end` says so.
- While the provider is down, sessions end when their access token expires.
- The standard is a draft. Version 06 of it and the MCP extension of 2026-07-28 are what the gateway follows. Few providers and clients support them today.
- Statements that only the holder of a key may use (`cnf`) are refused, because the gateway cannot check the key.
- A new entry in the list needs a restart. A new person in a group does not.
