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

## Without an approval

With [company access](reference.md#company-access), nobody approves clients in the browser. Your identity provider says who a person is and that they may use the gateway, and their group decides the agent. The client and the provider both have to support Enterprise-Managed Authorization, also called Cross App Access. MCP has a list of [clients](https://modelcontextprotocol.io/extensions/client-matrix) and of [providers](https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization#implementation-support) that do.

This example uses [dex](https://dexidp.io/), an open-source provider that you can put in front of LDAP, SAML and others. The gateway is `https://mcp.example.com`, dex is `https://login.example.com`, and the client is an editor that your company built with the TypeScript SDK. People in the group `support` become the agent `support-triage`.

1. **Create a secret** for the editor. The command prints it, with a hash for the gateway:

   ```bash
   mcp-gateway -new-client-secret
   ```

2. **Tell the gateway** whom to trust, and restart it. In the Helm chart, this is the value `companyAccess`.

   ```bash
   export GATEWAY_COMPANY_ACCESS='{
     "issuer": "https://login.example.com",
     "clients": [{ "client_id": "editor-at-gateway", "secrets_sha256": ["<the hash>"] }],
     "people": [{ "group": "support", "agent": "support-triage" }]
   }'
   ```

3. **Tell dex** that the editor may get statements for the gateway. `clientID` is the name of the editor at the gateway, and without `claims`, the gateway does not learn the groups:

   ```yaml
   oauth2:
     tokenExchange:
       tokenTypes:
         - urn:ietf:params:oauth:token-type:id_token
         - urn:ietf:params:oauth:token-type:id-jag
   staticClients:
     - id: editor
       name: Editor
       secret: <another secret, for the sign-in at dex>
       redirectURIs: ["http://127.0.0.1:9999/callback"]
       idJAGPolicies:
         audiences:
           "https://mcp.example.com":
             clientID: editor-at-gateway
             claims: ["groups"]
   ```

   This needs a dex that is newer than 2.46.1, which cannot put groups into a statement. Until there is a release, that is the image `ghcr.io/dexidp/dex:master`.

4. **Connect.** The editor signs the person in at dex once, with the scopes `openid email profile groups`, and keeps the ID token. The SDK does the rest, also when the access token expires:

   ```js
   import { Client, StreamableHTTPClientTransport, CrossAppAccessProvider, discoverAndRequestJwtAuthGrant } from "@modelcontextprotocol/client";

   const authProvider = new CrossAppAccessProvider({
     expectedIssuer: "https://mcp.example.com",
     clientId: "editor-at-gateway",
     clientSecret: process.env.GATEWAY_SECRET,
     assertion: async ({ authorizationServerUrl, resourceUrl, scope, fetchFn }) =>
       (await discoverAndRequestJwtAuthGrant({
         idpUrl: "https://login.example.com", clientId: "editor", clientSecret: process.env.DEX_SECRET, idToken,
         audience: authorizationServerUrl.replace(/\/$/, ""), resource: resourceUrl, scope, fetchFn,
       })).jwtAuthGrant,
   });
   const client = new Client({ name: "editor", version: "1.0.0" });
   await client.connect(new StreamableHTTPClientTransport(new URL("https://mcp.example.com/mcp"), { authProvider }));
   ```

To see that it worked, `mcp-gateway sessions` shows the person with `(company access)`.

**What we tested:** exactly this, with dex at commit `fa15f35`, `@modelcontextprotocol/client` 2.6.0 and everything on one computer, over HTTP. We have not tested the following, and the hints come from the documentation of these products:

- **Okta:** the issuer is the address of your organization, `https://<name>.okta.com`. In the application for the gateway, enter your `GATEWAY_OAUTH_ISSUER` as the issuer URL for cross-app access, and the `client_id` that the client has at the gateway. Okta [limits](https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization#implementation-support) how many statements a person gets per month, 250 without an extra product. With one every 15 minutes, that is 62 hours of work, so set `GATEWAY_ACCESS_TOKEN_TTL` to `1h`.
- **Claude** ([guide](https://claude.com/docs/connectors/building/enterprise-managed-auth)): it can use a secret, or sign with its own key. For the key, list `https://claude.ai/oauth/mcp-oauth-client-metadata/confidential_client` in `clients`, without a secret.

If it does not work, the [reference](reference.md#if-it-does-not-work) explains each answer of the gateway.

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
