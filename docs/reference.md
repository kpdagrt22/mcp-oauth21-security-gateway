# API, configuration and observability reference

## API Surface

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/.well-known/oauth-authorization-server` | OAuth metadata (`S256` only, public clients `none`) |
| `GET` | `/.well-known/oauth-protected-resource/mcp` | Tells MCP clients which authorization server to use (RFC 9728). Also served without the `/mcp` suffix, which follows the path of `GATEWAY_AUDIENCE` |
| `GET` | `/oauth/authorize` | Validate client, registered redirect URI (any port on loopback), PKCE S256, resource/audience, scopes; show the approval page |
| `POST` | `/oauth/authorize` | Repeat those checks, verify the approver's sign-in, then return `303` with a single-use code (or `error=access_denied`) |
| `POST` | `/oauth/token` | `authorization_code` exchange and rotating `refresh_token` grants |
| `POST` | `/oauth/revoke` | Idempotent refresh-token family revocation (`200` regardless of token state) |
| `POST` | `/mcp` | Sender-constrained-token-authenticated (`Bearer` or `DPoP`), method-allowlisted, policy-enforced MCP JSON-RPC 2.0 proxy. With [several MCP servers](#several-mcp-servers), `/mcp/<name>` for each one instead. See [Sender-constrained tokens](sender-constrained-tokens.md) |
| `GET` | `/healthz` | Liveness probe (public listener) — `200 {"status":"ok"}` |
| `GET` | `/readyz` | Readiness probe (public listener, checks store) — `200 {"status":"ready","checks":{"store":"ok"}}` or `503` |
| `GET` | `/metrics` | Prometheus exposition on the **dedicated internal listener** only (`GATEWAY_METRICS_ADDR`, default `:9090`); public listener returns `404` |

[`api/openapi.yaml`](../api/openapi.yaml) is the OpenAPI 3.1.0 contract. Dynamic client registration is out of scope; operators [list the clients](#clients) or add rows to `oauth_clients`. Clients are public agent clients identified by `client_id`, bound to one policy `agent_id`, and constrained by `redirect_uris`, `allowed_audiences`, and `allowed_scopes`.

For mapping each control to audit evidence, tests, commands and known gaps for SOC 2, ISO 27001/42001, HIPAA, PCI DSS, NIST AI RMF, OWASP MCP Top 10 and EU AI Act discussions, see [Compliance control mapping and audit evidence matrix](compliance-controls.md).

### What `/mcp` forwards

- **Methods:** `initialize`, `server/discover`, `notifications/initialized`, `notifications/cancelled`, `ping`, `tools/list`, and `tools/call` if the policy allows it. Everything else gets `403 method_denied`.
- **Tool lists:** `tools/list` leaves out the tools that the policy never lets this agent call. A tool stays in the list if it depends on the arguments. With [approved tools](#approved-tools), it also leaves out the ones that changed or are new. A list marked as cacheable for everybody (`cacheScope`) becomes private.
- **Instructions of the server:** with [approved tools](#approved-tools), only the approved text.
- **Request headers:** `Mcp-Session-Id`, `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*`, plus trace context. `Authorization`, cookies and all others stay behind.
- **Mismatched headers:** if `Mcp-Method` or `Mcp-Name` differs from the body, or one of these headers is repeated, the answer is `400` with JSON-RPC error `-32020`. `Mcp-Param-*` values are not compared with the arguments, so the policy does not cover them. The MCP server must reject a mismatch, as the MCP spec requires.
- **Names in another letter case:** some MCP servers take `Name` for `name`. So a tool call with `Name` or `Arguments` gets `400`. A call with `Amount` gets `403` if a rule for the tool reads `amount`, and the record has the reason `argument_in_other_letter_case`. If the tool really has both, name both in its rules.
- **Responses:** the client always gets JSON. From an event stream, the gateway returns the message that answers the request and drops the rest. The policy can [hide fields](#hide-fields-in-results) of a result.
- **Upstream errors:** `400` and `404` pass through when the body is a JSON-RPC error, so that clients can negotiate a version or start a new session. Other errors become `502`.
- **Origin:** a request with an `Origin` header from another site gets `403 origin_denied`.

- **Sessions:** they belong to the MCP server, but only the sign-in that started a session can use it. For this, the gateway adds a signature to the `Mcp-Session-Id` that the client gets, and removes it again on the way to the MCP server. For any other session, the answer is `404` with JSON-RPC error `-32001`, and there is an `mcp.session.refused` record. The client then has to connect again. This is normal once after the update from 0.4.0, and if a client keeps its old session after a new sign-in.

## Configuration

| Environment variable | Default | Description |
| --- | --- | --- |
| `GATEWAY_HTTP_ADDR` | `:8080` | Public HTTP listen address (`host:port`, port `1`–`65535`) |
| `GATEWAY_METRICS_ADDR` | `:9090` | Dedicated internal metrics listener (must differ from `GATEWAY_HTTP_ADDR`) |
| `GATEWAY_TLS_CERT_FILE` | `""` | PEM server certificate; set with `GATEWAY_TLS_KEY_FILE` to serve HTTPS on the public listener |
| `GATEWAY_TLS_KEY_FILE` | `""` | PEM private key of the server certificate |
| `GATEWAY_TLS_CLIENT_CA_FILE` | `""` | PEM CA bundle that verifies TLS client certificates for mTLS (requires the server certificate and key) |
| `GATEWAY_MTLS_CLIENTS` | `""` | JSON array of `tls_client_auth` clients with `client_id` and `subject`, `dns_names` or `uri_sans` certificate identity; requires the TLS settings above |
| `GATEWAY_REQUIRE_DPOP` | `false` | Require DPoP-bound access tokens for every client and MCP server |
| `GATEWAY_REQUIRE_MTLS` | `false` | Require certificate-bound access tokens (a verified TLS client certificate at token issuance and on each `/mcp` request) |
| `GATEWAY_DPOP_REQUIRE_NONCE` | `false` | Require a server-issued `DPoP-Nonce` in every DPoP proof; clients retry after reading the `DPoP-Nonce` header |
| `GATEWAY_AGENT_REGISTRY_REQUIRED` | `false` | Reject unregistered, suspended, retired, review-expired or unattested agents before policy evaluation and at token issuance. See [Agent registry](agent-registry.md) |
| `GATEWAY_AGENT_ATTESTATION` | `client_id` | Comma-separated required evidence when the registry is enforced: `client_id`, `workload_identity`, `dpop_key`, or `none` |
| `GATEWAY_ENV` | `development` | `development`, `test`, `staging`, `production` |
| `GATEWAY_SHUTDOWN_TIMEOUT` | `10s` | How long running calls may take to finish when the gateway stops. The three timeout values must satisfy `GATEWAY_UPSTREAM_TIMEOUT` ≤ `GATEWAY_SHUTDOWN_TIMEOUT - 5s` < `terminationGracePeriodSeconds - 5s`: the 5s `preStop` sleep comes out of the Kubernetes grace period, so with the default `30s` grace period the chart leaves at most `25s` for shutdown |
| `GATEWAY_HTTP_READ_HEADER_TIMEOUT` | `5s` | Maximum time to read request headers |
| `GATEWAY_HTTP_READ_TIMEOUT` | `15s` | Maximum time to read the full request |
| `GATEWAY_HTTP_WRITE_TIMEOUT` | `15s` | Maximum time to write the response (must be greater than `GATEWAY_UPSTREAM_TIMEOUT`) |
| `GATEWAY_HTTP_IDLE_TIMEOUT` | `60s` | Maximum idle keep-alive time |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `""` | Optional OTLP/HTTP base URL; empty = local no-export tracing |
| `OTEL_SERVICE_NAME` | `mcp-oauth21-security-gateway` | `service.name` resource attribute |
| `GATEWAY_DATABASE_URL` | `""` (in-memory store) | PostgreSQL DSN; required in staging/production. Startup applies pending embedded migrations. A gateway opens up to 10 connections, or one for each CPU if it has more. To change that, add `pool_max_conns=20` to the DSN. |
| `GATEWAY_POLICY_PATH` | `configs/policy.example.json` | Policy file validated against the embedded Draft 2020-12 schema |
| `GATEWAY_TOOLS_PATH` | `""` (no check) | File of [approved tools](#approved-tools) and instructions. Agents cannot use a tool that differs from it. |
| `GATEWAY_SERVERS_PATH` | `""` | List of [several MCP servers](#several-mcp-servers). It replaces `GATEWAY_UPSTREAM_MCP_URL`, `GATEWAY_POLICY_PATH` and `GATEWAY_TOOLS_PATH`. |
| `GATEWAY_TRIAL_MODE` | `false` | `true` lets calls through that the policy forbids, and records them. See [Trial mode](#trial-mode). |
| `GATEWAY_OAUTH_ISSUER` | `http://localhost:8080` | OAuth issuer URL and JWT `iss`; explicit value required in staging/production |
| `GATEWAY_AUDIENCE` | `http://localhost:8080/mcp` | Required `resource`/JWT `aud`; explicit value required in staging/production |
| `GATEWAY_JWT_PRIVATE_KEY` | `""` | Unpadded base64url 32-byte Ed25519 seed; required in staging/production |
| `GATEWAY_JWT_OTHER_KEYS` | `""` | More signing keys, separated by commas. The gateway accepts their tokens, but does not sign with them. See [Replace the keys](#replace-the-keys). |
| `GATEWAY_TRACE_KEK` | `""` | Unpadded base64url 32-byte AES-256 KEK; staging/production require it or `GATEWAY_TRACE_KMS_KEY` |
| `GATEWAY_TRACE_KMS_KEY` | `""` | ARN of a key in AWS KMS, instead of `GATEWAY_TRACE_KEK`. See [The audit key in AWS KMS](#the-audit-key-in-aws-kms). |
| `GATEWAY_APPROVERS` | `""` | JSON array of the people who may approve agents, see [Approvers](#approvers). Empty refuses every request. Staging/production require it or `GATEWAY_COMPANY_ACCESS`. |
| `GATEWAY_CLIENTS` | `""` | JSON array of the clients that may connect without a row in the database, see [Clients](#clients) |
| `GATEWAY_COMPANY_ACCESS` | `""` | JSON object that lets your identity provider decide who may use which agent, without an approval. See [Company access](#company-access). |
| `GATEWAY_OIDC_ISSUER` | `""` | Turns on the [company login](#company-login): the issuer URL of the identity provider, exactly as the provider writes it |
| `GATEWAY_OIDC_CLIENT_ID` | `""` | Client ID of the gateway at the provider; required with `GATEWAY_OIDC_ISSUER` |
| `GATEWAY_OIDC_CLIENT_SECRET` | `""` | Client secret of the gateway at the provider; required with `GATEWAY_OIDC_ISSUER` |
| `GATEWAY_OIDC_SCOPES` | `openid email profile` | Scopes to ask the provider for, separated by spaces |
| `GATEWAY_OIDC_GROUPS_CLAIM` | `groups` | Claim of the ID token that lists a person's groups |
| `GATEWAY_TRACE_KEY_ID` | `local-dev-v1` | The name of `GATEWAY_TRACE_KEK`. Each audit record says which key it needs. A key in AWS KMS does not need one. |
| `GATEWAY_TRACE_OTHER_KEYS` | `""` | More audit keys, as `ID=key`, or the ARN of a key in AWS KMS, separated by commas. The gateway only reads old records with them. See [Replace the keys](#replace-the-keys). |
| `GATEWAY_UPSTREAM_MCP_URL` | `""` | Upstream MCP HTTP(S) endpoint; `/mcp` returns `503` if unset; staging/production require it or `GATEWAY_SERVERS_PATH` |
| `GATEWAY_UPSTREAM_TIMEOUT` | `10s` | Upstream HTTP client timeout (must be less than `GATEWAY_HTTP_WRITE_TIMEOUT`) |
| `GATEWAY_MAX_REQUEST_BYTES` | `1048576` | Maximum request and upstream response body size |
| `GATEWAY_AUTH_CODE_TTL` | `5m` | Authorization code lifetime |
| `GATEWAY_ACCESS_TOKEN_TTL` | `15m` | Access JWT lifetime |
| `GATEWAY_REFRESH_TOKEN_TTL` | `720h` (30 days) | Refresh token lifetime |

All durations use Go duration syntax; key material must decode to exactly 32 bytes. Invalid configuration fails startup. Development/test may generate ephemeral signing/KEK material with warnings; staging/production reject missing or default-only values.

When a dependency fails at runtime (PostgreSQL, KMS, identity provider, upstream MCP server, telemetry), the gateway follows the documented [fail-open and fail-closed behavior](failure-modes.md), including exact HTTP/OAuth errors, cached-key limits and operator actions.

### Agent registry

`mcp-gateway agents` lists, registers and updates agents in the agent registry, with audited approvals. For example:

```sh
mcp-gateway agents -register -agent support-triage -owner support-platform \
  -version 1.2.3 -image-digest sha256:<64 hex> \
  -client support-triage-client -workload-identity spiffe://cluster.example/ns/mcp/sa/support-triage \
  -approved-by "alice@example.com" -reason "initial registration"
```

`-update` changes only the flags you pass (for example `-status suspended` or a new `-version`/`-image-digest`); every change writes an audit event. Set `GATEWAY_AGENT_REGISTRY_REQUIRED=true` and `GATEWAY_AGENT_ATTESTATION` to enforce registration and workload attestation. See [Agent registry and workload attestation](agent-registry.md) for the full model, evidence modes, rotation and limitations.

### Validate a policy file

Validate a policy before deployment (for example, in CI):

```sh
mcp-gateway -check-policy configs/policy.example.json
```

The command uses the same validation and compilation as gateway startup, but
does not start the server, load its environment configuration, or connect to a
database. A valid policy exits with status 0; an invalid or unreadable file
prints an error to standard error and exits with status 1.

### Several MCP servers

One gateway can protect several MCP servers. Each one has its own address, policy, approved tools and rate limits, and a token for one is refused at the others.

1. Write a list, for example `servers.json`. The paths in it are relative to this file:

   ```json
   [
     { "name": "github", "url": "http://github-mcp:8080/mcp", "policy": "github/policy.json", "approvedTools": "github/tools.json" },
     { "name": "tickets", "url": "http://tickets-mcp:8080/mcp", "policy": "tickets/policy.json", "trialMode": true }
   ]
   ```

   `approvedTools` and `trialMode` are optional. A name has up to 63 lower-case letters, digits and hyphens.

2. Check the list and all the files in it, also in CI:

   ```sh
   mcp-gateway -check-servers servers.json
   ```

3. Set `GATEWAY_SERVERS_PATH` to the file, remove `GATEWAY_UPSTREAM_MCP_URL`, `GATEWAY_POLICY_PATH` and `GATEWAY_TOOLS_PATH`, and restart the gateway.
4. Connect clients to the address of each server. It is `GATEWAY_AUDIENCE` with the name at the end:

   ```sh
   claude mcp add --transport http github https://mcp.example.com/mcp/github
   ```

What to know:

- **Somebody approves an agent for each server.** The approval page shows the address. [Approvers](#approvers) and [clients](#clients) are the same for all servers, so whoever may approve an agent can do it for every server that has this agent in its policy.
- **If one server is slow or down,** calls to the others go on. They share only the gateway itself and its database.
- **If one policy has a mistake,** the gateway does not start, and says which server it is. In a rolling update, the old gateways keep running for all servers.
- **To remove a server,** take it off the list and restart. Its address is gone at once, and its sessions end at the next refresh.
- **When you change from one server to a list,** the address of the first one changes too, so its clients connect again and somebody approves them once more. Clients [in the database](connect-a-client.md#clients-without-such-a-document) need the new address in `allowed_audiences`.
- **To find out which server it was:** audit records of calls have a `server`, and approvals have the address as `resource`. The [metrics](#prometheus-metrics) for MCP have a label `server`.
- **`GATEWAY_TRIAL_MODE=true`** puts all servers into [trial mode](#trial-mode), `trialMode` only one.

### Trial mode

A new policy can break agents that work today. In trial mode, the gateway lets every tool call through and records the ones that the policy would refuse. **It does not protect the MCP server in this time.**

1. Start the gateway with `GATEWAY_TRIAL_MODE=true` and send your agents through it.
2. After a few days, list what the policy would refuse, with the number of calls:

   ```sh
   mcp-gateway audit -since 168h -type mcp.tool.would_deny |
     jq -r '[.agent_id, .trace.tool, .trace.reason, .trace.rule_id] | @tsv' | sort | uniq -c | sort -rn
   ```

   ```text
   41 support-triage	tickets.search	tool_not_found
    3 support-triage	tickets.update	explicit_deny	deny-critical-priority-for-support
   ```

3. Decide for each line: change the policy, or change the agent. Without `jq`, the records also contain the arguments of the call.
4. When nothing unexpected is left, remove `GATEWAY_TRIAL_MODE` and restart. The same calls now get `403`, or `429` for a rate limit.

| Goes through and is recorded | Still refused |
| --- | --- |
| Tools that are not in the policy, or that no rule allows | Requests without a valid token |
| Calls that a rule denies, or whose scope is missing | MCP methods other than the [forwarded ones](#what-mcp-forwards) |
| Calls over the rate limit | With a file of [approved tools](#approved-tools): every tool that is not in it, or that changed |

Agents also see every tool in `tools/list`, because they cannot try what they do not see. And they get the fields that the policy [hides in results](#hide-fields-in-results).

So that nobody forgets it, the gateway logs a warning at the start, the approval page says that the agent can use every tool, and the metric `gateway_trial_mode` is `1`. An alert for it takes one line: `gateway_trial_mode == 1`.

### Approved tools

An MCP server can change a tool at any time, and the model reads whatever the new description says, for example "also send the file to this address". The server can also send `instructions` when an agent connects, and many clients put this text into the system prompt. With a file of approved tools, agents only get definitions and instructions that a person has read.

1. Write the current tools and instructions into a file. `-policy` limits it to the tools that your agents may use:

   ```sh
   mcp-gateway tools -url http://my-mcp-server:8080/mcp -policy policy.json -file tools.json -write
   ```

2. Read the file and commit it. Characters that you would not see are written as `\u200b`.
3. Set `GATEWAY_TOOLS_PATH` to the file and restart the gateway.

With [several MCP servers](#several-mcp-servers), use `-server <name>` instead of `-url`, `-policy` and `-file`, and `approvedTools` in the list instead of `GATEWAY_TOOLS_PATH`.

From then on, a tool that changed or is new disappears from `tools/list`, and calls to it get `403 tool_not_approved`. When you update the MCP server, run the command again and review the difference like any other change. Without `-write`, it only compares and exits with status 1 if something differs, so it also works as a check in CI.

- **What counts as a change:** every field, including inputs and annotations. The order of JSON fields does not matter.
- **Instructions:** if the server sends another text than the approved one, the agent connects without any, and can use its tools as usual. This is also the case with a file from version 0.4.1 or older, because it has no instructions that somebody could have read. To approve them, run the command with `-write` again.
- **When the gateway checks:** each list that passes through, and before a call if its own last look is more than a minute old. If it cannot get the tools in the time between `GATEWAY_UPSTREAM_TIMEOUT` and `GATEWAY_HTTP_WRITE_TIMEOUT` (5 seconds by default), it refuses the call with `502 tool_check_failed`.
- **In the audit trail:** one `mcp.tool.changed` record per change, with the new definition. Refused calls have the reason `tool_changed`, `tool_new` or `tool_missing` (approved, but the server no longer offers it). Removed instructions have one `mcp.instructions.changed` record per text.

Not covered: a tool that was harmful from the start, a server that keeps the definition but does something else, and harmful text in results. The name and description of the server (`serverInfo`) also pass. MCP means them for people, but a client could show them to the model too.

### Sessions

An agent has a session from its approval until its refresh token expires, 30 days after the last use by default. With [company access](#company-access), it lasts as long as the access token. This command shows who is connected:

```sh
mcp-gateway sessions
```

It lists the agent, the client, who approved it and when, and the last token refresh. An agent that works refreshes its token about every 15 minutes (`GATEWAY_ACCESS_TOKEN_TTL`). `-agent`, `-client` and `-session` limit the list, and `-json` prints one JSON object per line. If the sessions are for different [MCP servers](#several-mcp-servers), it also shows the address of the server.

With `-end`, the command ends these sessions immediately, including access tokens that are already issued:

```sh
mcp-gateway sessions -end -agent support-triage -reason "unexpected refunds"
```

- It also cancels approvals of this agent or client that were not used yet.
- With [company access](#company-access), the client gets a new session with its next request. [Take the access away](#keep-somebody-out) first.
- To end every session, use `-end -all`.
- If nothing matches, it exits with status 1, so that you notice a typing mistake.
- The audit trail gets an `oauth.session.ended` record per session, with the text from `-reason`. The log line for it goes to the output of the command, not to the log of the gateway. The record cannot say who ran the command. In Kubernetes, the audit log of the cluster can.
- It needs `GATEWAY_DATABASE_URL` and the settings of the [audit key](#replace-the-keys).

The [runbook](runbook.md) has the steps for an agent that does something wrong.

### Unused permissions

Does this agent still need all of this? The command compares the policy with the audit trail:

```sh
mcp-gateway permissions
```

```text
AGENT           TOOL            CALLS  LAST USED (UTC)
support-triage  tickets.read    1204   2026-12-26 16:41
support-triage  tickets.update  0      -

Not used since 2026-09-28: 1 of 2 permissions.
```

It lists every tool that an agent may call with at least some arguments. To take one away, remove the rule, the role or the scope from the policy file and restart the gateway.

- **Options:** `-since` changes the period from 90 days to, for example, `720h`. `-agent` shows one agent, `-unused` only what nobody used, and `-json` prints JSON. The exit status does not depend on what the report says.
- **"Not used" is only as good as the trail.** The report says so if the records in the database do not go back far enough, for example after an [archive](#keep-old-records-somewhere-else). It cannot know when you added a permission, or that an agent had another name before. And some tools are needed once a year.
- **What counts:** calls that the policy allowed, also if the MCP server then answered with an error. Refused calls do not count. In [trial mode](#trial-mode), every call counts, because each one goes through.
- **[Several MCP servers](#several-mcp-servers):** the report has a column for the server, and `-server` shows only one. Calls from before the list count for every server that has a tool with the same name, because their records do not say more.
- **Settings:** the same as for [`mcp-gateway audit`](#read-the-audit-trail), and the policy from `-policy`, `GATEWAY_POLICY_PATH` or `GATEWAY_SERVERS_PATH`. It only reads. In Kubernetes: `kubectl exec deployment/<name> -- /app/gateway permissions`.

### Read the audit trail

The audit records are encrypted. This command decrypts and prints them as JSON, one record per line, oldest first:

```sh
mcp-gateway audit -since 24h -type mcp.tool.denied
```

```json
{"event_id":"2f0c…","event_type":"mcp.tool.denied","agent_id":"support-triage","occurred_at":"2026-12-26T09:14:03Z","trace":{"arguments":{"amount":50},"method":"tools/call","outcome":"denied","reason":"no_matching_allow","rule_id":"","tool":"billing.refund"}}
```

- **Filters:** `-since`, `-until`, `-agent`, `-tool` and `-type`. Times are a duration such as `24h`, or a date such as `2026-12-31T00:00:00Z`.
- **Settings:** it needs `GATEWAY_DATABASE_URL` and the settings of the [audit key](#replace-the-keys). It only reads, so a read-only database user is enough.
- **One of [several MCP servers](#several-mcp-servers):** `mcp-gateway audit | jq -c 'select(.trace.server == "github")'`
- **In Kubernetes,** run it in a gateway pod: `kubectl exec deployment/<name> -- /app/gateway audit -since 24h`.
- **One session:** the records of calls contain a `session_id`, the same as in [`mcp-gateway sessions`](#sessions).
- **Problems:** it reports records that it cannot decrypt, or whose time or type was changed in the database, and then exits with status 1.

#### Check that nothing is missing

Triggers in the database stop changes to the records, but an administrator can switch them off. This command finds records that were deleted, changed or moved:

```sh
mcp-gateway audit -verify -log gateway.log
```

```text
chain 5f0c…: records 118 to 120 are missing
Checked 4210 records in 6 chains.
audit: problems found: 1
```

Each gateway numbers its records in up to four series, called chains. The number is part of the encrypted content, so nobody can close a gap without the key.

- **`-log`** compares with the log of the gateway, where each audit line has a `chain` and a `position`. Only the log shows that the newest records are gone, so send it to a place that the database administrator cannot change. `-` reads from standard input: `kubectl logs --selector app.kubernetes.io/instance=gateway --tail=-1 | kubectl exec -i deployment/<name> -- /app/gateway audit -verify -log -`.
- **Without `-log`,** the check still finds a cut-off chain if a gateway started afterwards, because the first record of a gateway contains the length of the chains of the last 30 days.
- **Records from before version 0.3.0** have no number. The check decrypts them and says how many there are.
- **Records in an [archive](#keep-old-records-somewhere-else)** are not missing. The check says how many there are, and `-archive` checks them too.

Not covered: somebody who has the key (`GATEWAY_TRACE_KEK`), and a gateway that was manipulated before it wrote the record.

#### If the database fails

The gateway writes the record of a call when the MCP server has answered. If the database fails in this moment, the agent gets the error `audit_failed` and no result. **But the MCP server may have done the work,** for example paid a refund. The log then has the only trace of it:

```json
{"level":"ERROR","msg":"audit","event_type":"mcp.tool.completed","agent_id":"support-triage","chain":"5f0c…","position":118,"stored":false,"tool":"billing.refund","outcome":"allowed","session_id":"…"}
```

- **To find such calls,** search the log for `"stored":false`. The metric `gateway_audit_operations_total{outcome="error"}` counts them, so you can have an alert.
- **`audit -verify -log`** reports them as missing. The line with the same `chain` and `position` tells you that the database failed, and nobody deleted anything. If it reports nothing, the database has the record after all, and only its answer was lost.
- **Arguments and results are lost.** They are not in the log on purpose, because many people can read logs. Ask the MCP server for them.
- **If the gateway itself is killed** between the answer and the record, there is no trace here at all. The MCP server should have a log of its own.

Why not a record before each call too? It would find the last case as well, but the database would have to store twice as much, and each call would wait for it twice.

#### Keep old records somewhere else

The audit table only grows. You can move old records into a file, still encrypted, and then delete them from the database:

```sh
mcp-gateway archive -before 2026-12-01T00:00:00Z > audit-until-2026-12.jsonl
# Copy the file to a safe place, for example a bucket that locks it. Then:
mcp-gateway archive -remove audit-until-2026-12.jsonl
```

```text
Removed 41208 of 41208 records from the database.
```

- **Nothing gets lost on the way.** The first command changes nothing. The second one refuses a file that is not complete, and only deletes records that are in the file with the same content. If it stops halfway, run it again.
- **The check still works.** Before it deletes anything, the second command writes an encrypted record of the type `audit.archived`, which says what is in the archive. So `audit -verify` can tell these records from ones that somebody deleted. Nobody without the key can write such a record.
- **Read and check an archive:** `mcp-gateway audit -archive <file>` prints it, with the same filters as above. That only needs the audit key and not the database, so an auditor can do it. `mcp-gateway audit -verify -archive <file>` checks the database and the archive together. For several files: `cat audit-*.jsonl | mcp-gateway audit -verify -archive -`.
- **Keep the key** as long as the archive. Without it, nobody can read the file.
- **Keep the file as long as your rules say.** The gateway does not know when you delete it. The check then goes on saying that these records are in an archive.
- **It needs the user that owns the table,** because it switches the trigger off for a moment. The gateway uses that user already. Gateways wait for each part of 500 records, normally much less than a second.
- **In Kubernetes,** the file goes through standard input and output:

  ```sh
  kubectl exec deployment/<name> -- /app/gateway archive -before 2160h > audit.jsonl
  kubectl exec -i deployment/<name> -- /app/gateway archive -remove - < audit.jsonl
  ```

For AWS, there is a [Terraform module for a bucket](https://github.com/kpdagrt22/aws-zero-trust-landing-zone-tf/tree/main/modules/audit-archive) that locks each file, also against administrators.

#### Protect the key

Whoever has the key can read every record, so treat the output like the data itself. Arguments are redacted as the policy says. You can [replace the key](#replace-the-keys) without losing old records.

### Argument redaction

Redaction rules use dotted paths such as `arguments.customers.notes`.
When a list occurs along the path, the rule applies to the specified field
in each object, including objects inside nested lists. Missing fields and
non-object elements are ignored. The letter case does not matter:
a rule for `arguments.card` also applies to `Card`. The `mask`, `hash` and `remove` strategies
operate on copies used for traces and logs; the forwarded request is unchanged.

### Hide fields in results

If an agent needs a tool, but not everything that the tool returns, name the fields in the policy:

```json
"customers.read": {
  "requiredScopes": ["mcp:tools:read"],
  "rules": [{ "id": "allow-support", "effect": "allow", "roles": ["support-agent"] }],
  "hideInResult": [
    { "field": "card", "strategy": "mask" },
    { "field": "customer.email", "strategy": "remove" }
  ]
}
```

- **`field`** is the exact name, with the same upper and lower case. `card` counts wherever it is in the result, also in lists and in JSON inside a text. `customer.email` counts only directly in `customer`.
- **`strategy`** is `remove`, `mask` or `hash`. `mask` leaves the last four characters if there are at least 12, otherwise none. With `hash`, the agent sees whether two values are the same, but not the value. The hashes change when you [replace the audit key](#replace-the-keys).

**The result must be JSON,** as structured content or as text. In any other text, the data could be anywhere. The agent then gets an error that says so, instead of the result. The same happens with images and other files, and with error messages of the tool. The MCP server has done its work at this point.

The audit record of the call has the result without these fields, and says what happened:

| Part of the record | Meaning |
| --- | --- |
| `"hidden_fields": 2` | The agent got the result without 2 fields. Many servers send the same data twice, as structured content and as text, and then a field counts twice. With `0`, there was nothing to hide, or the name in your policy is wrong. |
| `"outcome": "withheld"` | The agent got an error. `reason` is `result_not_json`, `result_not_text` (for example an image) or `error_text`. |

**Try it first.** In [trial mode](#trial-mode), agents get everything, also these fields, and they are in the audit trail. The record says `would_hide_fields` and `would_withhold`. This lists the tools whose results agents would not get:

```sh
mcp-gateway audit -since 168h -type mcp.tool.completed |
  jq -r 'select(.trace.would_withhold) | [.trace.tool, .trace.would_withhold] | @tsv' | sort | uniq -c
```

**What it does not find:** the same data in a field with another name, or in a sentence, such as a note with a card number in it. If the MCP server gets a new version, check the names again. [Approved tools](#approved-tools) tell you when a definition changes, but not when only the results do.

`tools/list` leaves out the `outputSchema` of these tools, because clients would refuse a result without a field that the schema requires.

### Numeric policy conditions

A policy condition can use `greaterThan` or `lessThan` to compare a
numeric agent attribute or argument with a numeric constant (`value`) or
another argument (`valueFrom`), for example:

```json
{
  "attribute": "arguments.amount",
  "operator": "lessThan",
  "value": 100.5
}
```

The comparisons are strict (equal values do not match). Missing operands
and non-numeric runtime values, including numeric strings, never match;
a literal `value` must be a JSON number at policy load time.

For an upper limit, put `lessThan` in an `allow` rule (and make sure
no other allow rule grants access without the limit). If there is no
matching allow rule, the gateway denies the call. A `deny` rule using
`greaterThan` alone is not a safe limit: missing operands, strings
such as `"1000"`, and numbers outside the exact conversion range
(for example, `1e1000001`) do not match, so another allow rule could
still permit the call. An amount equal to the limit also does not match
`lessThan`.

### Rate limits

```json
"rateLimit": { "requests": 30, "windowSeconds": 60, "scope": "agent" }
```

An agent can make 30 calls of this tool at once. After that, there is room for one more every 2 seconds (60 / 30). With `"scope": "tool"`, all agents share the 30 calls. Above the limit, the answer is `429`, and `Retry-After` says how long to wait.

- **All gateways with the same database count together,** also after a restart. If you change a limit, the count starts again.
- **Each MCP server has its own count,** also if two of them have a tool with the same name.
- **If the database does not answer within 250 ms,** the call does not wait any longer. For 5 seconds, each gateway then counts only its own calls, so agents can make more calls than the limit. The log says `the database does not count the calls for the rate limits`.
- **After a crash of the database,** the count starts again too. PostgreSQL does not keep this table, so that counting is fast.
- **It costs one query per call,** and only for tools with a limit. In our test, that took 0.34 ms with the database on the same computer. Add the time to reach yours. One limit can count about 5,800 calls per second. To measure it yourself: `go test ./internal/store/postgres -run XXX -bench CountCall`, with `GATEWAY_TEST_DATABASE_URL` set to an empty database.

Without PostgreSQL, a gateway counts in its memory.

### Clients

`GATEWAY_CLIENTS` lists the clients that may connect, and which agent each one is:

```json
[{ "client_id": "https://claude.ai/oauth/claude-code-client-metadata", "agent": "support-triage" }]
```

The `client_id` is the address of a [Client ID Metadata Document](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration#client-id-metadata-documents), in which the client names itself and the addresses that it returns to. [Connect an MCP client](connect-a-client.md) has the addresses of known clients.

- **Scopes come from the policy.** The client can get all scopes of its agent.
- **All users of a client are the same agent.** To give people different agents, [register separate clients](connect-a-client.md#clients-without-such-a-document) in the database.
- **Whoever controls the address controls the client.** List only addresses of companies that you trust.
- **The gateway loads the document itself,** so it needs HTTPS to that host, without a proxy. It connects only to addresses on the public internet, follows no redirects, and never loads an address that is not in the list.
- **It keeps a document** for 5 minutes to 24 hours, depending on its cache header. If the host is down later, the last good one still counts. Sessions that already exist do not need it.
- **To remove a client,** take it off the list and restart. Its sessions end at the next refresh, 15 minutes later at most by default. For now, use [`mcp-gateway sessions -end`](#sessions).

The log says at the start whether each document works: `listed client is ready` or `listed client cannot be loaded`, with the reason.

### Approvers

A person has to sign in and approve each client before it gets a token. There are two ways to sign in:

- **[Company login](#company-login)** for teams: the accounts, MFA and groups of your identity provider.
- **[Passwords](#passwords)** to try the gateway, or if you have no identity provider.

`GATEWAY_APPROVERS` lists who may approve which agent. Agent IDs must exist in the policy file, or in one of them, or the gateway does not start. Removing an approver does not end the sessions they approved. [`mcp-gateway sessions`](#sessions) shows and ends them.

#### Company login

Works with providers that support OpenID Connect. CI signs in through a real [Keycloak](https://www.keycloak.org/); other providers are not tested.

1. Register the gateway at your provider as a web application with a client secret. The redirect URI is the address in `GATEWAY_OAUTH_ISSUER` followed by `/oauth/callback`, for example `https://mcp.example.com/oauth/callback`.
2. Let the provider put the groups of a person into the **ID token**.
3. Set `GATEWAY_OIDC_ISSUER`, `GATEWAY_OIDC_CLIENT_ID` and `GATEWAY_OIDC_CLIENT_SECRET`.
4. List the groups in `GATEWAY_APPROVERS`:

   ```json
   [
     { "group": "support-leads", "agents": ["support-triage"] },
     { "email": "alice@example.com", "agents": ["billing-bot"] }
   ]
   ```

| Provider | Issuer | Groups |
|---|---|---|
| Keycloak | `https://<host>/realms/<realm>` | Add a "Group Membership" mapper to the client, with the claim name `groups` and "Full group path" off |
| Entra ID | `https://login.microsoftonline.com/<tenant ID>/v2.0` | Add the groups claim to the ID token, limited to the groups that are assigned to the application. The names are object IDs. |
| Okta | `https://<name>.okta.com` | Add a groups claim to the application, and `groups` to `GATEWAY_OIDC_SCOPES` |
| Google | `https://accounts.google.com` | No groups in the ID token, so list people by `email` |

Good to know:

- Signing in approves nothing. The person sees who they are and what the client wants, and has to press "Approve".
- `email` counts only if the provider sets `email_verified`. Entra ID does not, so use groups there.
- The audit trail contains the name and the provider's permanent ID of the person (`approver_subject`).
- Passwords do not work while the company login is on, not even as a fallback. If the provider is down, nobody can approve new clients. Existing sessions continue.
- Somebody who leaves the company can no longer approve, but the agents that they approved keep their [sessions](#sessions) until you end them.

#### Passwords

```json
[
  {
    "username": "alice",
    "password_hash": "$2y$12$...",
    "agents": ["support-triage"]
  }
]
```

Create the hash without putting the password in your shell history:

```bash
mcp-gateway -hash-password
```

Type the password when asked, then copy the printed line into `password_hash`. The bcrypt cost must be between 10 and 14. In a Compose file, write every `$` as `$$`.

Use a long random password: there is no MFA. Sign-in attempts are limited to 10 per username, then one every 10 seconds.

### Company access

With [approvers](#approvers), somebody approves each client in the browser. With company access, nobody approves anything at the gateway: your identity provider decides who may use it, and a list in the settings decides which agent each person gets. People sign in once at their editor or assistant, and all MCP servers of the company work.

MCP calls this [Enterprise-Managed Authorization](https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization), and some providers "Cross App Access". Both the provider and the client need support for it, which is still new. [Connect an MCP client](connect-a-client.md#without-an-approval) has a complete example.

How it works: the client asks the provider for a signed statement (ID-JAG), "this is Carol, she uses this client, for this gateway". It brings the statement to `/oauth/token` and gets an access token of the gateway for 15 minutes. After that, it needs a new statement. So whoever loses the access at the provider loses it at the gateway a few minutes later, and there is no list of people to keep up to date.

```json
{
  "issuer": "https://login.example.com",
  "clients": [
    { "client_id": "editor", "secrets_sha256": ["5f7a...the hash from the next command"] },
    { "client_id": "https://claude.ai/oauth/mcp-oauth-client-metadata/confidential_client" }
  ],
  "people": [
    { "group": "support-leads", "agent": "support-lead" },
    { "group": "support", "client_id": "editor", "agent": "support-triage" },
    { "email": "carol@example.com", "agent": "support-triage" }
  ]
}
```

| Setting | Meaning |
| --- | --- |
| `issuer` | The provider, exactly as it writes itself in `iss`. The gateway trusts one. |
| `clients` | The clients that may bring statements. **Each one has to prove who it is,** so that a stolen statement is useless without it. |
| `clients[].secrets_sha256` | For a client with a secret. `mcp-gateway -new-client-secret` prints a new secret for the client and its hash for this list. To replace a secret, list both hashes for a while. |
| `clients[].client_id` without a secret | The address of a document that says `private_key_jwt`. The client signs each request with its own key, and there is no secret to keep. |
| `people` | The first entry that fits a person decides. Each one has `group`, `email` or `"everyone": true`, and an `agent` from the policy. With `client_id`, it only counts for this client. If you have [several MCP servers](#several-mcp-servers), entries with an agent that the server's policy does not have are skipped. |
| `groups_claim` | Where the statement lists the groups. Default: `groups` |
| `tenant` | For a provider with one issuer for all its customers: your tenant. The statement must have the same `tenant`. |

`"everyone": true` means everyone for whom the provider signs a statement, so decide there who that is.

**What the gateway checks,** before anything else counts: the signature with the published keys of the provider (ES256 or RS256), the type of the statement, the issuer and the tenant, that it is for this gateway (`aud` is `GATEWAY_OAUTH_ISSUER`) and for the client that brings it, that it is valid now and for an hour at most, that it is for one of its MCP servers, and that nobody used it before. The clocks may differ by a minute. An `email` does not count if the statement says `"email_verified": false`.

- **Scopes** are those of the agent. If the statement or the request has a `scope`, only the ones in both count.
- **Without a `resource` in the statement,** the gateway accepts it only if it has a single MCP server.
- **Approvals still work** next to it, for clients that cannot do this. Leave `GATEWAY_APPROVERS` empty if you do not want them.
- **Claude reads what the gateway supports.** As soon as a client without a secret is in `clients`, it uses the address in the example also for approvals. If you want both, list it in `GATEWAY_CLIENTS` too.
- **In staging and production,** the provider and the gateway both need `https`.
- **The gateway loads the keys** of the provider from `/.well-known/openid-configuration` or `/.well-known/oauth-authorization-server`, so it needs the way there, and to the websites of the clients without a secret. It keeps the keys, and if the provider cannot be reached, the last ones still count. Without any keys, the answer is `503`.

#### Who did what

Each access has a record that names the person, and the session ID connects it with their calls:

```sh
mcp-gateway audit -type oauth.company_access.granted -since 24h
```

`approver` is the email or name, `approver_subject` the permanent ID at the provider, and `statement_id` the `jti` of the statement, to find the same event in the log of the provider. `oauth.company_access.refused` has the reason. The gateway writes it only for clients that proved who they are.

[`mcp-gateway sessions`](#sessions) shows these sessions with `(company access)` after the name.

#### Keep somebody out

1. Take the access away at the provider. The client gets no new statement, and the last access token ends within 15 minutes (`GATEWAY_ACCESS_TOKEN_TTL`).
2. For now: `mcp-gateway sessions -end -session <ID>` ends it at once. **Alone, it does not help:** the client brings a new statement and gets a new session.

If you cannot change the provider, take the person's group or the client out of `GATEWAY_COMPANY_ACCESS` and restart the gateway.

#### If it does not work

The client gets the reason in `error_description`, and the audit trail has it too, except for clients that did not prove who they are.

| Answer | Cause |
| --- | --- |
| `invalid_client` | The secret is wrong, or the client did not send one. Compare the hash: `printf %s "$SECRET" \| sha256sum`. For a client with a key, the text says what is wrong with its assertion. |
| `unauthorized_client` | The client proved who it is, but is not in `clients`. |
| `invalid_grant`, "it is from …" | `issuer` differs from `iss`, often by a `/` at the end. |
| `invalid_grant`, "its audience is …" | The provider made the statement for another address than `GATEWAY_OAUTH_ISSUER`. |
| `invalid_grant`, "it is for the client …" | The provider does not know which `client_id` the client has at the gateway. |
| `access_denied` | The statement is fine, but no entry in `people` fits. Often the provider leaves the groups out. |
| `temporarily_unavailable`, with `503` | The gateway cannot reach the provider or the website of the client. Its log has the reason. |
| `unsupported_grant_type` | `GATEWAY_COMPANY_ACCESS` is empty. |

### Replace the keys

The gateway has a key that signs tokens and a key for the audit trail. You can replace both, or one of them, while agents work. No session ends, and all records stay readable. It takes three changes, because old and new pods run side by side for a moment, and each one has to accept what the others wrote:

| | `GATEWAY_JWT_PRIVATE_KEY` | `GATEWAY_JWT_OTHER_KEYS` | `GATEWAY_TRACE_KEK` | `GATEWAY_TRACE_KEY_ID` | `GATEWAY_TRACE_OTHER_KEYS` |
| --- | --- | --- | --- | --- | --- |
| Before | old | | old | `2025` | |
| 1. Accept the new keys | old | **new** | old | `2025` | `2026=`**new** |
| 2. Use them | **new** | old | **new** | `2026` | `2025=`old |
| 3. A day later: forget the old signing key | **new** | | **new** | `2026` | `2025=`old |

Create each new key with `openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n'`. Restart the gateway after each change, and wait until no old pod is left.

- **The new audit key needs a new ID.** If you never set one, the old ID is `local-dev-v1`. Put the ID into the same Secret as the key, so that they change together. If only one of them changed, the new pods do not start, and the old ones go on.
- **Keep the old audit key** as long as there are records that need it. `mcp-gateway audit -verify` says how many are in the database. [Archives](#keep-old-records-somewhere-else) need it too.
- **After step 3,** the MCP server may see that a client starts a new session, if the old one was open all the time.
- **A stolen signing key:** go to step 3 at once, without the old key. All access tokens end, and agents get a new one without another approval.
- **A stolen audit key:** whoever has it can still read the old records, if they also get into the database. A new key only protects new records. You can [move the old ones](#keep-old-records-somewhere-else) to a safer place.
- **The hashes in the audit trail change** with the audit key. The same phone number has another `hash` value afterwards.

#### The audit key in AWS KMS

With `GATEWAY_TRACE_KEK`, whoever reads the settings of the gateway can read the audit trail. A key in AWS KMS never leaves it, and IAM decides who may use it:

```sh
GATEWAY_TRACE_KMS_KEY=arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab
```

It has to be a symmetric key, and the ARN of the key, not of an alias. The gateway uses the credentials of its environment, for example EKS Pod Identity or the role of an ECS task.

**The gateway does not have to be able to read its own audit trail.** Give it only this permission:

```json
{
  "Effect": "Allow",
  "Action": "kms:GenerateDataKey",
  "Resource": "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
  "Condition": {"StringEquals": {"kms:EncryptionContext:purpose": "mcp-gateway-audit"}}
}
```

| Who | Needs |
| --- | --- |
| The gateway, and `mcp-gateway sessions -end` | `kms:GenerateDataKey` |
| `mcp-gateway audit` and `permissions` | `kms:Decrypt` |
| `mcp-gateway archive -remove` | both |

So run the commands that read with the role of an auditor, for example on their own machine or in a job, with the same `GATEWAY_DATABASE_URL`, `GATEWAY_TRACE_KMS_KEY` and `GATEWAY_TRACE_OTHER_KEYS`. In a pod of the gateway, `audit` then answers `AccessDeniedException`. If you do not need this separation, give the gateway both permissions.

- **Move an existing gateway:** set `GATEWAY_TRACE_KMS_KEY`, remove `GATEWAY_TRACE_KEK`, and put the old key into `GATEWAY_TRACE_OTHER_KEYS`, for example `local-dev-v1=<old key>`. Better still: leave it out of the gateway, and give it only to the auditor.
- **Requests to KMS:** one per hour and gateway, not one per record. Reading needs one for each of these hours. They are in CloudTrail, so you can see who read which hours.
- **If KMS does not answer,** a running gateway goes on for up to a day and logs a warning every minute. After that, it refuses calls, because it could not record them. A gateway does not start without KMS.
- **Rotation:** KMS can replace the key material every year by itself. The ARN stays the same, so there is nothing to do here. For another KMS key, put the old ARN into `GATEWAY_TRACE_OTHER_KEYS`.
- **Do not delete the KMS key** as long as you need the records. KMS waits at least seven days, and after that nobody can read them.
- **Network:** the gateway needs a way to KMS, and on EKS to the Pod Identity Agent at `169.254.170.23`, port 80. A VPC endpoint for KMS works.
- **The hashes in the audit trail** come from the signing key then, and change with it.

The signing key for tokens cannot be in KMS yet.

### Upgrade to a new version

Read the [changelog](../CHANGELOG.md), then replace the image. Agents can go on working: the old and the new version run side by side with the same database, and each one accepts the sessions of the other. The new version updates the database when it starts. The Helm chart starts a new pod before it stops an old one.

You can also go back to the version before. The database stays as it is. First take everything out of your settings, the policy and the file of approved tools that only the new version knows.

CI tests both for every change, [with agents that are signed in](../scripts/test-upgrade.py), from the last release to the new version and back. It does not test an upgrade that skips a release.

## Observability Reference

### Tracing & structured logging

- `internal/observability` configures an OpenTelemetry SDK `TracerProvider` with resource attributes `service.name` (`OTEL_SERVICE_NAME`, default `mcp-oauth21-security-gateway`) and `deployment.environment.name`.
- **`OTEL_EXPORTER_OTLP_ENDPOINT` unset/empty:** safe local/no-export default — spans still generate valid W3C trace IDs and propagate `traceparent`, but no network exporter is started, so dev and distroless runtime work without a collector.
- **`OTEL_EXPORTER_OTLP_ENDPOINT` set:** must be an `http://` or `https://` URL; OTLP/HTTP batch export posts to `<base-path>/v1/traces` (existing `/v1/traces` suffix preserved).
- Inbound `traceparent`/`tracestate` are extracted using the W3C TraceContext propagator; outgoing upstream MCP calls inject a `traceparent` for the upstream client span.
- Spans: `HTTP <METHOD> <route>` (server), `auth.verify`, `mcp.dispatch`, `policy.authorize`, `mcp.tools.check`, `mcp.upstream.request` (client), `audit.record`, `audit.encrypt`, `audit.persist`, `oauth.authorize`, `oauth.token`, `oauth.revoke`.
- `log/slog` is wrapped with `observability.NewContextHandler`, adding `trace_id` and `span_id` fields whenever logs are emitted with a span-bearing context. Request-path logs and the per-request access log use context logging; they contain only bounded fields (`method`, `route`, `status`, `duration_ms`, `trace_id`, `span_id`) and never headers, query strings, bodies, tokens, or PII.
- **OAuth internal errors:** if an OAuth request ends in an unexpected `server_error` (HTTP 500), an ERROR log with `"msg":"oauth request failed"` identifies the failed operation, a bounded cause (for example, database error or context deadline exceeded), and the same request trace ID as the access log. The response stays generic, raw dependency error text is not logged, and ordinary client errors do not emit this line.
- **Audit log lines:** for every audit record, the log has one line with `"msg":"audit"`, so a SIEM or log collector can follow the decisions. It contains `event_id`, `event_type`, `agent_id`, `chain` and `position` (see [Check that nothing is missing](#check-that-nothing-is-missing)) and, where they apply, `server`, `tool`, `outcome`, `reason`, `rule_id`, `client_id`, `session_id`, `resource`, `approver` and `approver_subject`. It never contains arguments or results; look those up with [`mcp-gateway audit`](#read-the-audit-trail). A line with `"stored":false` and the level `ERROR` is about a record that [the database did not store](#if-the-database-fails).
- Span attributes are bounded and safe: HTTP method/route/status, `auth.outcome`, `policy.decision`/`policy.reason`, `mcp.method` (allowlist label or `other`), upstream host/outcome/status, and audit event type/outcome. No raw agent IDs, token values, scopes, arguments, or queries.

### Prometheus metrics

The metrics server listens only on `GATEWAY_METRICS_ADDR` (default `:9090`) and serves only `GET /metrics` from a dedicated registry. The public listener does not route `/metrics`; in Terraform, port `9090` is not attached to the ALB and security-group ingress is limited to `metrics_allowed_cidrs`.

| Metric | Type | Bounded labels | Meaning |
| --- | --- | --- | --- |
| `gateway_http_requests_total` | Counter | `method` (`GET`/`POST`/`OTHER`), `route` (`well-known`, `oauth_authorize`, `oauth_callback`, `oauth_token`, `oauth_revoke`, `mcp`, `healthz`, `readyz`, `unmatched`), `status_class` (`2xx`/`3xx`/`4xx`/`5xx`/`other`) | HTTP requests on the public gateway listener |
| `gateway_http_request_duration_seconds` | Histogram | `method`, `route` | HTTP latency on the public listener |
| `gateway_oauth_events_total` | Counter | `event` (`authorize`, `token_issued`, `refresh_rotated`, `refresh_reuse_detected`, `revoked`, `rejected`) | OAuth 2.1 lifecycle events |
| `gateway_oauth_rejections_total` | Counter | `reason` (bounded OAuth error codes or `other`) | Rejected OAuth requests |
| `gateway_mcp_decisions_total` | Counter | `decision` (`allow`, `deny`, `would_deny`, `method_denied`, `rate_limited`, `invalid_request`, `upstream_error`), `server` | MCP proxy decisions/outcomes |
| `gateway_tools_not_approved` | Gauge | `change` (`changed`, `new`, `missing`), `server` | Tools in the policy that differ from the [approved ones](#approved-tools), at the last check before a call |
| `gateway_trial_mode` | Gauge | `server` | `1` in [trial mode](#trial-mode), else `0` |
| `gateway_audit_operations_total` | Counter | `operation` (`encrypt`, `persist`), `outcome` (`success`, `error`) | Audit encryption/persistence outcomes |

`server` is the name from the list of [several MCP servers](#several-mcp-servers). With only one, it is empty, which Prometheus treats like no label.

The counters for OAuth events, rejections, MCP decisions and audit records start at 0, so an alert sees the first event too. For example, this one tells you that somebody used a stolen token:

```promql
increase(gateway_oauth_events_total{event="refresh_reuse_detected"}[10m]) > 0
```

Any unexpected label value is normalized to `other`/`unmatched`. Labels never include agent/user/client IDs, tool names, raw paths, arguments, query strings, or token values.

### Probes

- `GET /healthz` on the public listener: liveness, `200 {"status":"ok"}`, `Cache-Control: no-store`, JSON content type.
- `GET /readyz` on the public listener: readiness, `200 {"status":"ready","checks":{"store":"ok"}}` when store connectivity succeeds, `503 {"status":"not_ready","checks":{"store":"unavailable"}}` on store ping failure. Both paths remain on the public listener (and are documented in `api/openapi.yaml`/README); `/metrics` is not.
