# How fast is the gateway?

**In short:** a tool call takes less than a millisecond longer than without the gateway, and one gateway with one CPU handles about 3,000 calls per second. This includes everything that the gateway is there for: it checks the token and its session, evaluates the policy, and stores an encrypted audit record before the agent gets the result.

| One caller | Median | 95% of calls | 99% of calls | Calls per second |
| --- | --- | --- | --- | --- |
| Without a gateway | 0.08 ms | 0.12 ms | 0.20 ms | 11249 |
| With the gateway | 0.83 ms | 1.15 ms | 1.45 ms | 1157 |
| With version 0.4.1 | 1.33 ms | 1.72 ms | 1.98 ms | 729 |

| 32 callers at the same time | Median | 95% of calls | 99% of calls | Calls per second |
| --- | --- | --- | --- | --- |
| Without a gateway | 0.46 ms | 1.98 ms | 2.90 ms | 47892 |
| With the gateway | 10.65 ms | 14.17 ms | 16.63 ms | 3041 |
| With version 0.4.1 | 29.04 ms | 32.48 ms | 35.94 ms | 1092 |

With 32 callers, the calls wait for each other, because they keep one CPU busy all the time. The MCP server of the test answers at once. A real one often needs 100 ms and more, and then most of this difference disappears.

**The setup:** a standard runner of GitHub Actions for public repositories (4 virtual CPUs, 16 GB) on 27 December 2026, [in this run](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/actions/runs/52064223936). Everything runs on this one machine: the callers, the MCP server, PostgreSQL 16 with its default settings and a real disk, and the gateway with one CPU (`GOMAXPROCS=1`) and 512 MB of memory. Each call has a [policy](../loadtest/policy.json) with two conditions and two arguments that are hidden in the audit trail, and a result of 2 KB. In the end, the test counts the audit records: one for each call.

The runners differ, and in another run everything can take half or twice as long. Compare only numbers from the same run.

## What it depends on

- **The way to the database.** Each call needs two answers from PostgreSQL, one for the session and one for the audit record, and a third one if the tool has a [rate limit](reference.md#rate-limits). In the test, it is on the same machine. If yours is 1 ms away, add 2 or 3 ms.
- **The disk of the database.** PostgreSQL waits for it before it confirms an audit record. If many calls end at the same time, the gateway stores up to 50 of their records at once.
- **The size of the results.** The gateway reads each one to keep personal data out of the audit trail.
- **A CPU limit.** Linux stops a container for a moment when it used up its share. With a limit of one CPU, 5% of the calls took three times as long as the median, and only 1.2 times without. The [Helm chart](../deploy/helm/mcp-oauth21-security-gateway/README.md) sets none.
- **More gateways** handle more calls, because they share nothing but the database.

## Measure it yourself

You need only Docker:

```bash
docker compose -f loadtest/compose.yaml up --build --exit-code-from loadtest
docker compose -f loadtest/compose.yaml down -v
```

It takes about three minutes and calls the same tool without a gateway, through the last release, and through the version in your folder, in turns. `LOADTEST_ROUNDS` and `LOADTEST_ROUND` (for example `10s`) make it longer. On your own computer, close other programs first.

For your own setup, compare the time in the [metric](reference.md#prometheus-metrics) `gateway_http_request_duration_seconds` with that of your MCP server, or look at the span `mcp.upstream.request` in a [trace](reference.md#tracing--structured-logging).

## So that it stays like this

CI runs this test for every pull request. It fails if the median call takes more than 1.5 times as long as with the last release, if a call fails, or if an audit record is missing. Smaller differences can be chance.
