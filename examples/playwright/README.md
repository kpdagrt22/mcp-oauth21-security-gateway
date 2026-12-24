# Playwright MCP behind the gateway

A browser is a powerful tool to hand to an agent. Here the agent may open two approved pages and read them. It cannot click, type, upload files or run scripts.

You need Docker with Compose v2 and Claude Code. The Playwright image is about 1.7 GB.

## Start it

```bash
git clone https://github.com/kpdagrt22/mcp-oauth21-security-gateway.git
cd mcp-oauth21-security-gateway/examples/playwright
docker compose up -d
```

## Connect Claude Code

```bash
claude mcp add --transport http --client-id claude-code my-browser http://127.0.0.1:18080/mcp
claude mcp login my-browser
```

Your browser opens the approval page. Sign in as `alice` with the password `local-dev-only`.

## Try it

| Ask Claude Code to | What happens |
| --- | --- |
| open `https://example.com/` and summarize it | Allowed |
| open `https://example.org/` | Denied: the page is not in the policy |
| click a link on the page | Denied: no rule allows `browser_click` |

The gateway writes each call to its audit table, with the arguments encrypted:

```bash
docker compose exec postgres psql -U gateway \
  -c 'SELECT occurred_at, event_type FROM audit_events ORDER BY occurred_at DESC LIMIT 10'
```

## Change what the agent may do

Edit [`policy.json`](policy.json), then run `docker compose restart gateway`. Claude Code reconnects by itself.

- **Another page:** add its address to the list under `browser_navigate`. The match is exact, so `https://example.com` without the final slash is a different value.
- **Another tool:** add an entry under `tools`. The server's [tool list](https://github.com/microsoft/playwright-mcp#tools) has the names.

## What this does not protect against

- **Redirects.** The policy checks the address the agent asks for, not where the page sends the browser next.
- **What a page says.** An approved page can still contain text that misleads the agent.
- **Shared networks.** The passwords here are public. The port is open on your own machine only; keep it that way.

## Clean up

```bash
claude mcp remove my-browser
docker compose down
```
