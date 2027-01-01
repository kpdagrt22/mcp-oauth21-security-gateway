# Runbook: an agent does something wrong

For example, it calls tools that it should not need, or somebody stole its token. The commands run in a gateway pod. In Kubernetes, put `kubectl exec deployment/<name> --` in front and use `/app/gateway` instead of `mcp-gateway`. Elsewhere, start the gateway image with the same settings and give it the arguments, for example `sessions`.

## 1. Stop it

```sh
mcp-gateway sessions
```

```text
SESSION                           AGENT           CLIENT                 APPROVED BY  SINCE (UTC)       LAST REFRESH
b9b18b13e38c5c0f2c0a4be63c3f6a1d  support-triage  support-triage-client  alice        2026-12-26 09:14  2026-12-26 11:02
```

End all sessions of the agent:

```sh
mcp-gateway sessions -end -agent support-triage -reason "unexpected refunds"
```

Its next request gets `401`, also with a token that is still valid. It cannot come back until somebody approves it again, except with [company access](reference.md#company-access).

- **Only one session:** `-end -session <ID>`. **Every agent:** `-end -all`.
- **`(company access)` after a name:** nobody approved this session, so the client comes back by itself. [Take the access away](reference.md#keep-somebody-out) at your identity provider first.
- **Nobody should approve it for now:** take the client off [`GATEWAY_CLIENTS`](reference.md#clients) and restart the gateway, or disable it in the database if it has a row there.

  ```sql
  UPDATE oauth_clients SET enabled = false WHERE client_id = 'support-triage-client';
  ```

This does not cancel a call that the MCP server is already working on. It also does not help if the agent can reach the MCP server without the gateway, so [close that way](../deploy/helm/mcp-oauth21-security-gateway/README.md#network-policy).

## 2. Look at what it did

Save the records first, then search in the file:

```sh
mcp-gateway audit -agent support-triage -since 48h > incident.jsonl
```

```sh
# How often did it call which tool, and with which result?
jq -r 'select((.trace.tool // "") != "") | [.trace.tool, .trace.outcome, .trace.reason] | @tsv' incident.jsonl | sort | uniq -c

# Everything that one session did, with the arguments
jq 'select(.trace.session_id == "<ID>")' incident.jsonl
```

The file contains data from the calls, so keep it like the data itself. To be sure that nobody removed a record, [check the audit trail](reference.md#check-that-nothing-is-missing).

## During a dependency outage

If PostgreSQL, KMS, the identity provider, the upstream MCP server or telemetry fails, see [Fail-open and fail-closed behavior](failure-modes.md) for the exact client errors, audit/log signals and operator actions. The short version: authentication, policy, agent registry and audit paths fail closed; shared rate limits degrade to per-replica counting; telemetry can be unavailable without blocking requests.

## 3. Let it back in

1. Fix the cause: a narrower rule in the [policy](../README.md#the-policy-behind-it), [approved tools](reference.md#approved-tools) if the MCP server changed one, or a new device for the client.
2. If you disabled the client or took it off the list, undo that.
3. Connect the client. An approver sees the approval page, as at the first time.
