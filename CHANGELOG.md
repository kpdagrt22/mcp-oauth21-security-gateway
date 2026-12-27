# Changelog

## 0.5.0

One serious security fix, several MCP servers behind one gateway, and access through your company login without an approval.

**Everyone should upgrade,** above all if your MCP server is written in Go.

**Before you upgrade:**

- **You write the policy by hand?** Check it with the new version: `mcp-gateway -check-policy policy.json`. A policy with the same key twice is refused now.
- **You use a file of approved tools?** Write it again after the upgrade. Until then, agents work without the instructions of the MCP server. Keep the old file: 0.4.1 cannot read the new one.
- **You use the Helm chart?** It needs Kubernetes 1.30 or newer.
- **Your database allows few connections?** Each gateway opens up to 10. Add `pool_max_conns` to `GATEWAY_DATABASE_URL` for fewer.

Agents can go on working during the upgrade, and you can go back to 0.4.1. [What to know](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.5.0/docs/reference.md#upgrade-to-a-new-version)

### Security

- **Policy bypass (high).** An agent with access to one tool could run others, or go over a limit for an argument, by adding a name in another letter case: `"Name"` next to `"name"`, or `"Amount"` next to `"amount"`. The gateway checked one, and an MCP server that ignores the letter case used the other. We could do it with servers built on the official Go SDK 1.2.0 and on mcp-go 0.43.0, and with an argument also on mcp-go 1.10.0. The gateway now refuses such a call, with `400` for the name of the tool and `403` for an argument that a rule reads. Redaction in the audit trail ignores the letter case too. The fix in 0.1.1 did not go far enough. ([GHSA-grf8-jxfc-vmm4](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/security/advisories/GHSA-grf8-jxfc-vmm4))

  The audit trail shows the arguments in both spellings. It does not show a second `"Name"`, so to find that, compare it with the log of your MCP server.
- **A policy with the same key twice is refused.** Until now, only the last one counted, for example of two lists of rules for one tool, and a rule that denies could get lost without a message. The gateway now does not start with such a policy and names the key.
- **Approved tools include the instructions of the MCP server.** Many clients put this text into the system prompt, so a server that was taken over could use it to tell agents what to do. `mcp-gateway tools` now writes it into the file of approved tools, and agents get only the approved text. [Approved tools](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.5.0/docs/reference.md#approved-tools). (#62)

### New

- **Several MCP servers behind one gateway.** List them in a file, and set `GATEWAY_SERVERS_PATH` or `servers` in the Helm chart. Each server has its own address, for example `/mcp/github`, with its own policy, approved tools and rate limits, and a token for one gets `401` at the others. If one is down, the others go on. With a single server, nothing changes. [How to set it up](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.5.0/docs/reference.md#several-mcp-servers). (#45)
- **Let your identity provider decide who may use which agent,** without an approval in the browser. The gateway accepts signed statements of your provider (MCP calls it Enterprise-Managed Authorization, others Cross App Access), and `GATEWAY_COMPANY_ACCESS` or `companyAccess` in the Helm chart says which group acts as which agent. When somebody leaves the company, their access ends within minutes. The audit trail names the person. It needs a client and a provider that support this, which are still few. [An example with dex](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.5.0/docs/connect-a-client.md#without-an-approval). (#46)
- **Hide fields of a result from agents.** With `hideInResult`, the policy names the fields that agents do not get, for example a card number. They are not in the audit trail either. If the result is not JSON, the agent gets an error instead, and trial mode shows you before which tools that affects. [How it works](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.5.0/docs/reference.md#hide-fields-in-results). (#50)
- **The audit key can stay in AWS KMS.** Set `GATEWAY_TRACE_KMS_KEY`. The gateway then only needs the permission to write records, and only the people with `kms:Decrypt` can read them. [Permissions and details](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.5.0/docs/reference.md#the-audit-key-in-aws-kms). (#49)
- **Replace the keys while agents work.** `GATEWAY_JWT_OTHER_KEYS` and `GATEWAY_TRACE_OTHER_KEYS` have the keys that the gateway still accepts, or already does. No session ends, and old audit records stay readable. [Step by step](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.5.0/docs/reference.md#replace-the-keys). (#49)
- **See which permissions nobody uses.** `mcp-gateway permissions` lists the tools that each agent may call, how often it did in the last 90 days, and when it did last. It also says if the audit trail does not go back that far. [How to read it](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.5.0/docs/reference.md#unused-permissions). (#52)
- **Move old audit records out of the database.** `mcp-gateway archive` writes them into a file, still encrypted, and then deletes exactly these from the database. `mcp-gateway audit -archive` reads and checks the file, also without the database. [How it works](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.5.0/docs/reference.md#keep-old-records-somewhere-else). (#48)
- **Check what you install.** Each release now has a signed list of its components (SBOM), and a script builds a released binary again and compares it with the published one, byte for byte. [The commands](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.5.0/docs/check-a-release.md). CodeQL searches each change for security problems. (#56)

### Better

- **No lost requests during an upgrade in Kubernetes.** A pod stopped at once, while the cluster still sent it requests, and some of them failed. This happened with each new policy too. Now a pod waits 5 seconds before it stops.
- **Rate limits count the calls of all gateways together,** if they use the same database. Until now, two pods allowed twice as many calls. A restart does not reset the count any more. If the database is slow, each gateway counts for itself for a moment, as before. [Details and cost](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.5.0/docs/reference.md#rate-limits). (#51)
- **Almost three times as many calls per second,** and each one takes less time. The gateway looks for personal data only where it can be, stores the audit records of several calls together, and keeps more connections open. With a result of 1 MB, it used to need half a second only to look for personal data, and now about a tenth of that.
- **Alerts see the first event.** The metrics for OAuth events, rejections, MCP decisions and audit records now exist from the start, with the value 0. Until now, each one appeared with its first event, and the usual alert for a stolen token missed exactly that one. (#75)
- **A call is in the log if its audit record gets lost.** If the database fails while the MCP server works on a call, the agent gets an error, but the work may be done. The log now has a line about it, with the tool, the agent and `"stored":false`, and `audit -verify -log` reports the record as missing. [What to do then](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.5.0/docs/reference.md#if-the-database-fails). (#71)
- **OAuth errors have an `error_description`,** so clients can show why something failed.
- **Numbers for the speed of the gateway,** with a load test that you can run yourself, and that CI runs for every change. [How fast is the gateway?](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.5.0/docs/performance.md) (#53)
- **Upgrade while agents work, and go back if you have to.** CI now tests this for every change: the last release and the new version run side by side with one database, and sessions, audit records and settings work with both. [What to know before](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.5.0/docs/reference.md#upgrade-to-a-new-version). (#54)

## 0.4.1

One security fix, and two pages for teams that want to try the gateway.

**Before you upgrade:** clients that are connected with a session of the MCP server have to connect again once, in Claude Code with `/mcp`. Nobody has to sign in again, there is no change to the database, and you can go back to 0.4.0.

- **A session of the MCP server belongs to one sign-in.** Some MCP servers keep data in a session, for example an open browser page. Until now, an agent that knew the ID of another agent's session could use it. Now it gets `404`. The IDs are random, so the other agent had to find one first, for example in a log. The policy applied to each call all the time. (#70)
- **A guide for the first two weeks.** [It leads you](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.4.1/docs/first-two-weeks.md) from a trial that blocks nothing to full protection, with a folder to start from. Every step has a command and a way to see that it worked. (#58)
- **One page for your security team.** [The gateway and the OWASP MCP Top 10](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.4.1/docs/owasp-mcp-top-10.md) names the test for each protection, and says what is not covered. (#57)
- The reference now says that trial mode does not relax the file of approved tools: a tool that is not in it, or that changed, is still refused.

## 0.4.0

Connect Claude Code and VS Code without touching the database.

**Before you upgrade:** nothing to prepare. The gateway removes two foreign keys from the database when it starts, which takes a moment and changes no data. Clients in `oauth_clients` work as before, sessions stay as they are, and you can go back to 0.3.0.

- **Connect Claude Code and VS Code without SQL.** List the client and its agent in `GATEWAY_CLIENTS`, or in `clients` of the Helm chart. The gateway reads the rest from the document that the client publishes about itself. [Connect an MCP client](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.4.0/docs/connect-a-client.md) has the addresses. (#47)
- **The approval page warns about clients on your own computer,** because any program there can claim to be, for example, Claude Code.
- **You can delete a client from `oauth_clients`** while it has sessions. They end at the next refresh.
- **The examples need no database step any more:** [a browser that may only open approved pages](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.4.0/examples/playwright/README.md) and [GitHub, limited to one repository](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.4.0/examples/github/README.md).

With `GATEWAY_CLIENTS`, the gateway needs HTTPS to the websites of the clients that you list, without a proxy. If it has no way to the internet, keep using `oauth_clients`.

## 0.3.0

For teams: company login, a Helm chart, an emergency stop and an audit trail that shows if a record is missing.

**Upgrade if you use 0.2.0,** because of the first security fix below.

**Before you upgrade:** the gateway adds columns and indexes to the database when it starts. PostgreSQL reads the audit table for this, so plan a quiet moment if the table is large. Sessions and settings stay as they are, and you can go back to 0.2.0.

### Security fixes

- **Disabling a client ends its sessions.** With `enabled = false` in `oauth_clients`, a client could not get a new approval, but could keep refreshing a session that it already had. The same applies now when a client is given to another agent. Access tokens that are already issued still work until they expire, 15 minutes by default.
- **A session can no longer survive its revocation** if the client gets a new token in the same moment, or if the clocks of two gateways differ.
- **A call can no longer go without an audit record.** Before, there was none if the agent closed the connection before the answer, or if the answer was too large or not valid. The MCP server may have done the work anyway.
- **A `tools/list` result with a second list under another spelling,** such as `Tools`, is refused. Some clients could have read that list instead of the filtered one.

### New

- **A Helm chart for Kubernetes,** published with each release. The [chart's README](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.3.0/deploy/helm/mcp-oauth21-security-gateway/README.md) has the steps.
- **Approvers can sign in with their company account** (OpenID Connect), so MFA and offboarding work as for everything else. A group in the identity provider decides who may approve which agent. (#40)
- **Block tools that changed after they were approved.** `mcp-gateway tools` writes the tools of the MCP server into a file for review. With `GATEWAY_TOOLS_PATH`, agents can neither see nor call a tool that differs from it. (#41)
- **Emergency stop:** `mcp-gateway sessions` lists who is connected and who approved it. With `-end`, it ends the sessions of an agent, a client or everybody at once. A [runbook](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.3.0/docs/runbook.md) has the steps for an incident. (#44)
- **Try a policy without blocking anybody:** with `GATEWAY_TRIAL_MODE=true`, calls that the policy forbids go through, and the audit trail says why they would be refused. (#43)
- **Read and export the audit trail** with `mcp-gateway audit`, by time, agent, tool and type. Before, only code could decrypt it. (#39)
- **Find missing audit records:** `mcp-gateway audit -verify` finds records that somebody deleted, changed or moved in the database. It cannot check records from before this version for gaps. (#42)

### Changed

- **`tools/list` shows an agent only the tools that the policy can allow it.** Before, it showed every tool of the MCP server.
- **Every audit record is also a log line** with the decision, but without arguments and results, so that a SIEM can follow along.
- **Audit records of calls** now contain the client and the session, and records of a rate limit have a `reason`, like the other refused calls.
- **The approval page is easier to use** with a keyboard, a screen reader or a dark screen. Thank you, @AnkitPorwal04! (#33)

## 0.2.0

The first release with outside contributions. Thank you, @AnkitPorwal04, @sivapriya874, @haseemajaz and @loaff123!

**Before you upgrade:** the gateway now refuses to start if `GATEWAY_HTTP_WRITE_TIMEOUT` is not longer than `GATEWAY_UPSTREAM_TIMEOUT`. With such settings, clients lost the connection on slow tool calls. The defaults are fine.

- **Check a policy file without starting the gateway:** `-check-policy <file>`, for example in CI. (#15)
- **Hash an approver password:** `-hash-password`, without Docker or `htpasswd`. (#25)
- **Redaction rules reach inside lists.** Before, a rule for a field inside a list did nothing, so the field stayed in the encrypted audit record. (#28)
- **Two examples that start with one command:** a browser that may only open approved pages, and GitHub limited to one repository. (#16)
- **Uppercase letters in policy tool names,** such as `getUser`. (#27)
- **`greaterThan` and `lessThan` in policy conditions.** Write limits as `allow` rules with `lessThan`; the reference explains why. (#29)

## 0.1.1

A security fix. Everyone should upgrade from 0.1.0.

- **Policy bypass (high).** An approved agent could run a tool that its policy denies, by sending a request that the gateway and the MCP server read differently, for example with both `"method"` and `"Method"`. It worked only against MCP servers that ignore unknown fields. The gateway now refuses such requests with `400`.
- **Large numbers in policy conditions.** Whole numbers above 2^53 could count as equal when they differ in the last digits. They are now compared exactly.

If you ran 0.1.0, look in the audit trail for `mcp.lifecycle.completed` events whose parameters contain a tool name. That finds the simplest form of the bypass, not every form.

## 0.1.0

The first release: a gateway between AI agents and an MCP server. It decides which agent may call which tool, with which arguments, and records every call in an encrypted audit trail.

**This is a tested lab project, not ready for production.** Read the [limitations](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.1.0/README.md#limitations) before you expose it to a network.

### What it does

- **A person approves each agent.** Nobody gets a token until a listed approver signs in.
- **Short-lived tokens bound to one agent and one server.** Reusing an old refresh token shuts down the whole session.
- **A policy per tool.** Scopes, roles, conditions on the arguments and rate limits. Tools are denied unless a rule allows them.
- **Works with existing MCP clients.** Tested with Claude Code and the official TypeScript SDK, up to MCP version 2026-07-28.
- **An encrypted audit trail** in PostgreSQL, where triggers block updates and deletes.
- **OpenTelemetry traces and Prometheus metrics,** without tokens or arguments in them.

### Main limitations

- Approvers sign in with a password. There is no single sign-on or MFA.
- Clients are registered by hand in the database.
- Only tools pass through, not resources or prompts.

### Get it

- **See it work:** run the [one-command demo](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.1.0/README.md#try-it).
- **Container image** for amd64 and arm64: `docker pull ghcr.io/kpdagrt22/mcp-oauth21-security-gateway:0.1.0`
- **Binaries** for Linux, macOS and Windows are attached below.
- **Set it up:** [configuration](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.1.0/docs/reference.md#configuration), then [connect a client](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/blob/v0.1.0/docs/connect-a-client.md).

To check that a download was built from this repository:

```bash
gh attestation verify <file> --repo kpdagrt22/mcp-oauth21-security-gateway
```
