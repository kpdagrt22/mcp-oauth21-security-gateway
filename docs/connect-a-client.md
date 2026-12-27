# Connect an MCP client

Clients that follow the MCP authorization spec find the sign-in page by themselves. You tell the gateway which clients may connect, and which agent each one is.

Tested with Claude Code 2.1.323 and the official TypeScript SDK (`@modelcontextprotocol/sdk` 1.32.3 and `@modelcontextprotocol/client` 2.6.0), against the reference server `@modelcontextprotocol/server-everything` 2.5.0.

**In a hurry?** These examples run everything with one command: [a browser that may only open approved pages](../examples/playwright/README.md) and [GitHub, limited to one repository](../examples/github/README.md).

## Claude Code and VS Code

These clients describe themselves in a document on the web. List the address of the document, and the agent from your policy that decides which tools the client may call:

```bash
export GATEWAY_CLIENTS='[{"client_id":"https://claude.ai/oauth/claude-code-client-metadata","agent":"support-triage"}]'
```

In the Helm chart, this is the value `clients`.

| Client | `client_id` | Tested |
| --- | --- | --- |
| Claude Code | `https://claude.ai/oauth/claude-code-client-metadata` | Signs in and connects |
| Visual Studio Code | `https://vscode.dev/oauth/client-metadata.json` | Only that the gateway accepts the document |

Restart the gateway. It logs `listed client is ready` for each client. Then connect with nothing but its address:

```bash
claude mcp add --transport http my-gateway http://127.0.0.1:18080/mcp
claude mcp login my-gateway
```

Your browser opens the approval page. After an approver signs in, `claude mcp list` shows the server as connected.

`GATEWAY_CLIENTS` needs version 0.4.0 or newer. With an older one, use the database, as described below. [Clients](reference.md#clients) in the reference has the details, for example what happens if the document cannot be loaded.

## Clients without such a document

Add a row to `oauth_clients`. This one is for Claude Code with an ID that you choose, and fits the [local setup](development.md#manual-docker-compose-quickstart):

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
- `allowed_audiences` must contain the value of `GATEWAY_AUDIENCE`. That is also the URL the client connects to. With [several MCP servers](reference.md#several-mcp-servers), list the address of each one that the client may use, for example `https://mcp.example.com/mcp/github`.

To shut a client out later, set `enabled` to `false`. Its access tokens still work until they expire, 15 minutes by default.

Then give the client its ID:

- **Claude Code:** `claude mcp add --transport http --client-id claude-code my-gateway http://127.0.0.1:18080/mcp`
- **TypeScript SDK:** return the `client_id` from `clientInformation()` in your `OAuthClientProvider`. The SDK does the rest.
- **Other clients:** look for a setting called "OAuth client ID". A client that only supports dynamic registration cannot connect.

## If it does not work

| What you see | Cause |
| --- | --- |
| `redirect_uri is not registered for client` | The host or path differs from `redirect_uris`. Check `localhost` against `127.0.0.1`. |
| The client says the server does not support dynamic registration | The client is not in `GATEWAY_CLIENTS`, and it has no client ID in its settings. |
| `client is not registered` | The `client_id` is neither in `GATEWAY_CLIENTS` nor in the database. Compare it letter by letter. |
| `the gateway cannot load the document of this client right now` | The gateway cannot reach the website of the client. Its log has the reason, `listed client cannot be loaded`. |
| The client reports a resource mismatch | The URL in the client differs from `GATEWAY_AUDIENCE`. |
| `tool_denied` for a tool that is in the list | The policy allows the tool, but not with these arguments. |
| `tool_not_approved`, or a tool is missing in the list | The MCP server changed the tool since somebody [approved it](reference.md#approved-tools), or it is new. |
| `method_denied` for resources or prompts | The gateway passes on tools only. |
