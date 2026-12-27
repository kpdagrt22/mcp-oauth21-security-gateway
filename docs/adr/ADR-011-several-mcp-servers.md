# ADR-011: Several MCP Servers Behind One Gateway

- **Status:** Accepted
- **Date:** 2026-12-27
- **Deciders:** @kpdagrt22

## Context

The gateway protected exactly one MCP server. A team with five servers needed five gateways, each with its own sign-in page, keys, database settings and audit trail. That is a lot of work, and an approver sees five sites that look the same.

A token must still work for one server only. Otherwise, an agent that was approved to read tickets could use the same token to change code.

## Decision

- **Each server has its own address, `/mcp/<name>`,** and this address is the audience of its tokens. MCP clients already ask for a token for exactly the address that they connect to ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)), so they need no change. The check that existed before refuses a token for another server.
- **What decides about a call belongs to one server:** the policy, the approved tools, trial mode and the count for rate limits. Two servers can have a tool with the same name.
- **What decides about people belongs to the gateway:** the sign-in, the approvers, the clients, the keys, the database and the audit trail. An approval is for one agent at one server, and its record has the address.
- **If a server is slow or down, the others go on.** Each request waits only for its own server, at most for `GATEWAY_UPSTREAM_TIMEOUT`, and holds no connection to the database in this time. Nothing limits the requests of all servers together. The gateway does not ask the servers when it starts, and `/readyz` does not depend on them.
- **If a policy is wrong, the gateway does not start,** also if the other servers are fine. In a rolling update, the old gateways then keep running. A gateway that starts without this one server would look healthy, and somebody would find out from an agent.
- **The settings for one server stay as they were,** with the address `/mcp`. The list cannot be combined with them, so that nobody thinks that a policy applies that does not.

## Alternatives

- **One gateway for each server.** The strongest separation, and still possible. It is the better choice if one team must not be able to change the policy of another one, or if a server needs its own database.
- **One address with the tools of all servers,** for example `github.create_issue`. An agent connects once. But then one token opens everything, the names of the tools change, and one slow server delays the list for all.
- **A host name for each server,** for example `github.mcp.example.com`. It separates as well as a path, but needs DNS and a certificate for each server.
- **Servers in the database, with an API to change them.** Useful for hundreds of servers. For a few, a file in Git has a review and a history without any code.

## Consequences

- An agent that uses three servers needs three approvals.
- An approver can approve an agent for every server whose policy has this agent. To keep that apart, use another agent ID in each policy.
- Changing from one server to a list changes the address of the first one, so its clients connect again.
- All servers share the memory and CPU of the gateway. Very many calls to one of them can slow down the others.
- A new server or policy needs a restart.
