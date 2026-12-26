# Connect an MCP client

Clients that follow the MCP authorization spec find the sign-in page by themselves. They need two things from you: a client registration and the gateway's URL.

Tested with Claude Code 2.1.323 and the official TypeScript SDK (`@modelcontextprotocol/sdk` 1.32.3 and `@modelcontextprotocol/client` 2.6.0), against the reference server `@modelcontextprotocol/server-everything` 2.5.0.

**In a hurry?** These examples run everything with one command: [a browser that may only open approved pages](../examples/playwright/README.md) and [GitHub, limited to one repository](../examples/github/README.md).

## 1. Register the client

The gateway has no dynamic client registration, so add a row to `oauth_clients`. This one fits the [local setup](development.md#manual-docker-compose-quickstart):

```sql
INSERT INTO oauth_clients (client_id, client_name, agent_id, redirect_uris, allowed_audiences, allowed_scopes, enabled)
VALUES (
  'claude-code', 'Claude Code', 'support-triage',
  ARRAY['http://localhost/callback'],
  ARRAY['http://127.0.0.1:18080/mcp'],
  ARRAY['mcp:tools:read', 'mcp:tools:call'], true
);
```

- `agent_id` must exist in the policy file. It decides which tools the client may call.
- `redirect_uris` must match exactly, except that `http://localhost`, `http://127.0.0.1` and `http://[::1]` accept any port, because desktop clients pick a free one. `localhost` and `127.0.0.1` are different hosts here.
- `allowed_audiences` must contain the value of `GATEWAY_AUDIENCE`. That is also the URL the client connects to.

To shut a client out later, set `enabled` to `false`. Its access tokens still work until they expire, 15 minutes by default.

## 2. Connect

### Claude Code

```bash
claude mcp add --transport http --client-id claude-code my-gateway http://127.0.0.1:18080/mcp
claude mcp login my-gateway
```

Your browser opens the approval page. After an approver signs in, `claude mcp list` shows the server as connected.

### TypeScript SDK

Return the `client_id` from `clientInformation()` in your `OAuthClientProvider`. The SDK does the rest.

### Other clients

Look for a setting called "OAuth client ID". A client that only supports dynamic registration cannot connect.

## If it does not work

| What you see | Cause |
| --- | --- |
| `redirect_uri is not registered for client` | The host or path differs from `redirect_uris`. Check `localhost` against `127.0.0.1`. |
| The client says the server does not support dynamic registration | No client ID is configured in the client. |
| The client reports a resource mismatch | The URL in the client differs from `GATEWAY_AUDIENCE`. |
| `tool_denied` for a tool that is in the list | The policy allows the tool, but not with these arguments. |
| `tool_not_approved`, or a tool is missing in the list | The MCP server changed the tool since somebody [approved it](reference.md#approved-tools), or it is new. |
| `method_denied` for resources or prompts | The gateway passes on tools only. |
