# GitHub MCP server behind the gateway

Let an agent triage issues in **one** repository. It never sees your GitHub token, and every request for another repository or another tool is refused.

```text
Claude Code -> gateway (policy, audit) -> add-token (adds the GitHub token) -> GitHub MCP server
```

You need Docker with Compose v2 and Claude Code.

## 1. Choose the repository

In [`policy.json`](policy.json), replace `octocat` and `Hello-World` with your owner and repository. Write them exactly as GitHub shows them: the match is case-sensitive.

## 2. Create a token

Create a [fine-grained token](https://github.com/settings/personal-access-tokens/new) for that repository only, with **Contents: read** and **Issues: read and write**. The policy is one lock and the token's own limits are the second, so do not use a token that can reach everything.

## 3. Start it

```bash
git clone https://github.com/kpdagrt22/mcp-oauth21-security-gateway.git
cd mcp-oauth21-security-gateway/examples/github
read -rs GITHUB_TOKEN && export GITHUB_TOKEN   # paste the token, press Enter
docker compose up -d
```

## 4. Connect Claude Code

```bash
claude mcp add --transport http --client-id claude-code my-github http://127.0.0.1:18080/mcp
claude mcp login my-github
```

Your browser opens the approval page. Sign in as `alice` with the password `local-dev-only`.

## Try it

| Ask Claude Code to | What happens |
| --- | --- |
| list the open issues of your repository | Allowed |
| comment on one of them | Allowed, 10 per hour at most |
| read an issue in `torvalds/linux` | Denied: the policy allows one repository |

The agent sees four tools, because `GITHUB_TOOLS` in [`compose.yaml`](compose.yaml) limits what the server offers. To allow another tool, add it there **and** in `policy.json`, then run `docker compose up -d --force-recreate github gateway`.

## Use the same pattern for other servers

The gateway never forwards the agent's token and adds none of its own. For any MCP server that wants an `Authorization` header, put a small proxy like [`Caddyfile`](Caddyfile) between the two.

## What this does not protect against

- **What an issue says.** Anyone can open an issue in a public repository, and its text can mislead the agent. The policy limits the damage: it can only read this repository and comment.
- **Shared networks.** The passwords here are public. The port is open on your own machine only; keep it that way.

## Clean up

```bash
claude mcp remove my-github
docker compose down
```
