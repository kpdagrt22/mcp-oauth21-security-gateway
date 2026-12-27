# The first two weeks

For a team that wants to find out whether the gateway fits. You put it in front of one MCP server, watch what your agents really do, turn that into a policy, and only then let the gateway block: first unknown tools (step 6), then everything that the policy forbids (step 8).

> **Use a test system.** This is a tested lab project that nobody outside has reviewed yet. Until step 6, the gateway only watches and protects nothing.

| When | Step | You know that it worked when |
| --- | --- | --- |
| Day 1 | [1. Choose a server](#1-choose-a-server) | You can say what an agent must never do there |
| | [2. Start the gateway](#2-start-the-gateway) | It shows you every tool of the server |
| | [3. Connect Claude Code](#3-connect-claude-code) | Your first call is in the audit trail |
| Days 2 to 5 | [4. Work as usual](#4-work-as-usual) | The list of calls grows |
| Day 6 | [5. Write the policy](#5-write-the-policy) | Only calls that you want to refuse are left on the list |
| Day 7 | [6. Approve the tools](#6-approve-the-tools) | The gateway says that all tools are as approved |
| Day 8 | [7. Connect your SIEM](#7-connect-your-siem) | You find the newest record in both places |
| Day 9 | [8. Switch on the protection](#8-switch-on-the-protection) | A forbidden call fails |
| Day 10 | [9. Practise an emergency](#9-practise-an-emergency) | The agent is out within a minute |
| Day 14 | [10. Decide](#10-decide) | You have numbers, not a feeling |

You need Docker with Compose v2, `jq`, `openssl` and Claude Code. The commands are for Bash. On Windows, use Git Bash or WSL. For a team that shares one gateway, see [In Kubernetes](#in-kubernetes).

## 1. Choose a server

A good first MCP server:

- **Your agents already use it,** so there are real calls to learn from.
- **Something could go wrong,** or there is nothing to protect. But choose its test system, not the real one.
- **It speaks HTTP** ("Streamable HTTP"). The gateway cannot start a server that runs as a local program.
- **You need its tools.** The gateway refuses resources and prompts.

If the server wants a token, the gateway does not send one. The [GitHub example](../examples/github/compose.yaml) shows a small proxy that adds it.

No server at hand? The folder in step 2 contains one to practise with, the [reference server](https://github.com/modelcontextprotocol/servers/tree/main/src/everything) of the MCP project. One of its tools, `get-env`, shows the environment variables of the server. That is where many systems keep their passwords.

## 2. Start the gateway

Copy the folder, and keep your copy in version control. Git ignores the file `.env`, which will contain secrets.

```bash
git clone --depth 1 https://github.com/kpdagrt22/mcp-oauth21-security-gateway.git
cp -r mcp-oauth21-security-gateway/examples/first-two-weeks mcp-gateway-trial
cd mcp-gateway-trial
```

Create the secrets:

```bash
key() { openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n'; }
{
  echo "POSTGRES_PASSWORD=$(openssl rand -hex 16)"
  echo "GATEWAY_JWT_PRIVATE_KEY=$(key)"
  echo "GATEWAY_TRACE_KEK=$(key)"
} > .env
chmod 600 .env
```

Create a user for yourself. An agent gets access only after a person has signed in and approved it:

```bash
password=$(openssl rand -hex 12)
hash=$(echo "$password" | docker compose run --rm --no-deps -T gateway -hash-password)
echo "GATEWAY_APPROVERS='[{\"username\":\"me\",\"password_hash\":\"$hash\",\"agents\":[\"first-agent\"]}]'" >> .env
echo "User: me, password: $password"
```

**Your own server:** add its address to `.env`. A server on your computer has the name `host.docker.internal`, for example `MCP_SERVER_URL=http://host.docker.internal:3000/mcp`.

Now start it, and define `gw` as a short name for the command line of the gateway. The rest of the guide uses it, so define it again in a new terminal.

```bash
docker compose up -d --wait
gw() { docker compose exec -T gateway ./gateway "$@"; }
```

**It worked if** the gateway shows you what the server offers:

```bash
gw tools -policy "" -file config/tools.json
```

```text
new      "echo"
new      "get-annotated-message"
new      "get-env"
...
tools: differences from config/tools.json: 24
```

"New" means that nobody has approved these tools yet. That comes in step 6. Read the list now: is there a tool that no agent should ever use?

## 3. Connect Claude Code

```bash
claude mcp add --transport http my-server http://127.0.0.1:18080/mcp
claude mcp login my-server
```

Your browser opens the approval page. It warns you that the gateway is in trial mode. Sign in as `me`, with the password from step 2.

Then give Claude Code something to do. With the practice server:

- "Add 20 and 22 with the tool of my-server."
- "Ask my-server for the weather in Chicago."
- "Show me the environment variables of my-server."

**It worked if** you see the calls:

```bash
gw audit -since 1h -type mcp.tool.completed | jq -r '[.occurred_at[0:16], .agent_id, .trace.tool] | @tsv'
```

```text
2026-12-27T09:14	first-agent	get-sum
2026-12-27T09:14	first-agent	get-structured-content
2026-12-27T09:15	first-agent	get-env
```

If something fails, look at the [usual causes](connect-a-client.md#if-it-does-not-work). [Other clients](connect-a-client.md) work too.

## 4. Work as usual

Use the agents as before for a few days, but only through the gateway. Nobody is blocked. The gateway records each call that the policy would refuse, and at the start that is nearly every call.

**It worked if** this list grows:

```bash
gw audit -since 24h -type mcp.tool.would_deny | jq -r .trace.tool | sort | uniq -c | sort -rn
```

```text
     41 get-sum
     12 get-structured-content
      1 get-env
```

Look at it together once a day. Ask about each tool that surprises somebody: who needs it, and what for?

## 5. Write the policy

For each tool on the list, look at the arguments that the agents really used:

```bash
gw audit -type mcp.tool.would_deny -tool get-structured-content | jq -c .trace.arguments | sort | uniq -c | sort -rn
```

```text
      9 {"location":"Chicago"}
      3 {"location":"New York"}
```

| What you see | What you write into `config/policy.json` |
| --- | --- |
| Any argument is fine | A rule without a condition |
| Always the same few values | A list of them, with `in` |
| A number that should have a limit | `lessThan`, see [numeric conditions](reference.md#numeric-policy-conditions) |
| Only the agent's own customer, project or tenant | A comparison with the agent, as in the [example policy](../configs/policy.example.json) |
| Personal data or secrets | `redaction`, so that they are not in the audit trail. For results, [`hideInResult`](reference.md#hide-fields-in-results), so that the agent does not get them either |
| Nobody needs the tool | Nothing. What is not in the policy will be refused. |

This rule allows the weather for two cities:

```json
{
  "id": "allow-our-cities",
  "effect": "allow",
  "roles": ["user"],
  "when": {
    "attribute": "arguments.location",
    "operator": "in",
    "value": ["Chicago", "New York"]
  }
}
```

The finished policy for the practice server is in the folder. Check it, and restart the gateway:

```bash
cp config/policy-after-trial.json config/policy.json
gw -check-policy config/policy.json && echo "The policy is valid"
docker compose restart gateway
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
```

Work on, then look at what the new policy would refuse:

```bash
gw audit -since "$since" -type mcp.tool.would_deny | jq -r '[.trace.tool, .trace.reason] | @tsv' | sort | uniq -c
```

```text
      1 get-env	tool_not_found
```

**It worked if** only calls that you want to refuse are left. Until then, repeat this step.

## 6. Approve the tools

An MCP server can change the description of a tool at any time, and the model believes what it reads there. So the gateway can keep to the version that you have read:

```bash
docker compose run --rm --user "$(id -u)" approve-tools
```

Read the file `config/tools.json`: does a description tell the model to do something else than the tool is for? If it is fine, commit it.

**From the next command on, the gateway blocks every tool that is not in this file or that changed, also in trial mode.** So tell your team first. What the policy says about arguments still only counts from step 8 on.

```bash
echo "GATEWAY_TOOLS_PATH=config/tools.json" >> .env
docker compose up -d --wait
```

**It worked if** both agree:

```bash
gw tools
```

```text
All tools are as approved (2).
```

After an update of the MCP server, run `approve-tools` again, read the difference, and restart the gateway. [Approved tools](reference.md#approved-tools) has the details.

## 7. Connect your SIEM

The gateway prints one line of JSON for each decision. Collect the output of its container like that of any other container. The lines contain no arguments and no results, those are only in the encrypted audit trail.

```bash
docker compose logs --no-log-prefix gateway | jq -c 'select(.msg == "audit")' | tail -n 3
```

**It worked if** you can find the newest record in your SIEM. This is its ID:

```bash
gw audit -since 24h | tail -n 1 | jq -r .event_id
```

Good first alerts:

| `event_type` | What it means |
| --- | --- |
| `oauth.refresh_token.reuse` | Somebody used an old token again. It may be stolen, and the gateway has ended the session. Look at it now. |
| `mcp.tool.changed` | The MCP server changed a tool that you have approved. In trial mode, it also comes for each tool that is not in your file. |
| `oauth.authorize.sign_in_failed`, many | Somebody guesses a password |
| `mcp.tool.denied`, many from one agent | The policy is too narrow, or something has misled the agent |
| `oauth.session.ended` | Somebody used the emergency stop |

Lines in your SIEM also show if somebody deletes records from the database. This compares the two:

```bash
docker compose logs --no-log-prefix gateway | gw audit -verify -log -
```

## 8. Switch on the protection

```bash
echo "GATEWAY_TRIAL_MODE=false" >> .env
docker compose up -d --wait
```

Tell your team, and ask Claude Code again. With the practice server, the sum and the weather in Chicago still work, but the weather in Los Angeles is refused. `get-env` has been gone since step 6.

**It worked if** you see the refusal:

```bash
gw audit -since 1h -type mcp.tool.denied | jq -r '[.trace.tool, .trace.reason] | @tsv'
```

```text
get-structured-content	no_matching_allow
```

If somebody cannot work, set `GATEWAY_TRIAL_MODE=true` in `.env`, run `docker compose up -d` and go back to step 5.

**Now close the way around the gateway.** An agent that reaches the MCP server directly is not protected. Remove the server from the settings of your clients, take back the tokens for it, and let your network admit only the gateway. Then try it from the computer of an agent, with the address of your server. This has to fail:

```bash
curl --max-time 5 http://127.0.0.1:3001/mcp
```

## 9. Practise an emergency

Pretend that somebody has stolen the token of your agent. See who is connected, and stop it:

```bash
gw sessions
gw sessions -end -agent first-agent -reason "practice"
```

```text
Ended sessions: 1
```

**It worked if** Claude Code cannot use the server any more. Then save what the agent did in the last two days:

```bash
gw audit -agent first-agent -since 48h > incident.jsonl
```

Sign in again with `claude mcp login my-server`. Before you go on, agree on three things:

- **Who may stop an agent,** also at night, and do they have access to the gateway?
- **Where do they find the [runbook](runbook.md)?**
- **Where is a copy of `GATEWAY_TRACE_KEK`?** Without this key, nobody can read the audit trail.

## 10. Decide

How often did the agents use which tool, and what was refused?

```bash
gw audit -since 336h |
  jq -r 'select(.event_type == "mcp.tool.completed" or .event_type == "mcp.tool.denied") | [.trace.tool, .trace.outcome] | @tsv' |
  sort | uniq -c
```

```text
    118 get-structured-content	allowed
      4 get-structured-content	denied
    362 get-sum	allowed
```

From the next version on, `gw permissions -unused` also shows [what the policy allows and nobody used](reference.md#unused-permissions). You can take that out again.

Go on if you can say yes to these:

- Since step 8, was every refusal right?
- Can all clients that you need connect?
- Can you live with the [limitations](../README.md#limitations)?
- Has your security team read what the gateway [does not cover](owasp-mcp-top-10.md)?

Then, in this order: [sign in with your company accounts](reference.md#company-login) instead of a password, move to Kubernetes, and add the next MCP server. Each one needs its own gateway.

**If not, please [tell us why](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/new/choose).** That helps the project more than anything else.

To remove everything, **including the audit trail**:

```bash
claude mcp remove my-server
docker compose down --volumes
```

## In Kubernetes

The folder above is for one computer. If several people should use one gateway, install the [Helm chart](../deploy/helm/mcp-oauth21-security-gateway/README.md) instead of step 2, with `--set env.GATEWAY_TRIAL_MODE=true`, and define `gw` like this:

```sh
gw() { kubectl -n mcp-gateway exec -i deployment/gateway-mcp-oauth21-security-gateway -- /app/gateway "$@"; }
```

`gw audit` and `gw sessions` then work as in this guide, and so does the plain `gw tools` after step 6. To change a setting, run your install command again as `helm upgrade`, with the new value:

| Step | In Kubernetes |
| --- | --- |
| 2. See the tools | `echo '{"tools":{}}' \| gw tools -policy "" -file /dev/stdin` |
| 5. New policy | `--set-file policy=policy.json`. If the policy is invalid, the new pods do not start, and the old ones keep running. |
| 6. Approve the tools | Create the file with [this command](reference.md#approved-tools), from a computer that reaches the MCP server. Then `--set-file approvedTools=tools.json`. |
| 7. See the log | `kubectl -n mcp-gateway logs --selector app.kubernetes.io/instance=gateway --tail=-1`. New pods start with an empty log, so collect it all the time. |
| 8. Protection on | `--set env.GATEWAY_TRIAL_MODE=false` |
| 8. No way around | A [network policy](../deploy/helm/mcp-oauth21-security-gateway/README.md#network-policy) for the gateway, and one for the MCP server |
