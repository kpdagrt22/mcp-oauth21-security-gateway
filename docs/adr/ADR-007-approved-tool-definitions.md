# ADR-007: Approved Tool Definitions

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** @kpdagrt22

## Context

The policy decides by the name of a tool. The MCP server can change what is behind the name at any time: the description that the model reads, or the inputs that it asks for. OWASP calls this [tool poisoning](https://owasp.org/www-project-mcp-top-10/). The gateway passed such changes on.

## Decision

- A file contains the approved definition of each tool, as `tools/list` returned it. `mcp-gateway tools -write` creates it, and people review it like code. `GATEWAY_TOOLS_PATH` turns the check on.
- **The file has the full text, not only a hash.** A reviewer sees which words changed.
- **Agents get the definition from the file,** not the equal one from the server. Two JSON parsers can read the same bytes differently, so "equal" for the gateway could be something else for the client.
- **The gateway looks at the tools itself** before a call, at most once a minute. Agents ask for the list when they connect, and may then work for hours.
- **If it cannot check, it refuses the call.** Otherwise a server could switch the check off by not answering.
- A tool that the server does not list is refused too, because there is nothing to compare.
- **The file also has the `instructions` of the server** (added on 2026-12-27). Another text is removed, and the agent still connects, because its tools are safe without it. A file without instructions approves none.

## Alternatives

- **Trust on first use:** remember what the server offered first. No file to maintain, but nobody has read it, and a restart would accept a changed tool.
- **Hashes in the policy file.** Shorter, but the reviewer only sees that something changed.
- **Look for suspicious words** in descriptions. It misses new wording and blocks harmless tools. It could be added as a hint for the reviewer.
- **Check in the background.** Calls would never wait, but a check that fails unnoticed needs a second rule about how old a result may be.

## Consequences

- An update of the MCP server needs an update of the file. Until then, agents work without the changed tools.
- A change can go unnoticed for up to a minute, but only for calls. Agents never see a changed definition.
- One call per minute and pod takes a little longer, and the MCP server gets a few more requests.
- Not covered: a tool that was harmful from the start, the same definition with other behavior, and results.
