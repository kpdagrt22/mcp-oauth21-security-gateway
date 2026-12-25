# ADR-004: Approver Sign-In on the Authorization Endpoint

- **Status:** Accepted. [ADR-006](ADR-006-company-login.md) adds sign-in through an identity provider.
- **Date:** 2026-12-23
- **Deciders:** @kpdagrt22

## Context

`/oauth/authorize` issued a code to any caller that knew a registered `client_id` and redirect URI. Both are public values, so anyone who could reach the endpoint could get a token for the agent bound to that client.

## Decision

- `GET /oauth/authorize` validates the request and shows a page. It never issues a code.
- `POST /oauth/authorize` issues a code only when an approver signs in, chooses Approve, and is listed for that client's agent.
- Approvers come from `GATEWAY_APPROVERS`, with bcrypt password hashes. With no approvers, every request is refused.
- There is no login session, so each authorization needs the password again and nothing can be approved in the background.
- The approval is written to the audit log before the code is issued. If that write fails, no code is issued.
- Sign-in attempts are limited per username. Unknown users, wrong passwords and approvers of other agents all get the same answer.

## Alternatives

- **Sign-in through an OpenID Connect provider.** Better for a team: single sign-on, MFA and central offboarding. It needs an external provider and more code, so it is the next step rather than the first.
- **A session cookie after sign-in.** Fewer password prompts, but it adds CSRF and silent-approval risks for a flow that a person runs once per client every 30 days or less.

## Consequences

- An agent cannot authorize itself. A person has to approve it once, then the refresh token keeps the session going.
- Removing an approver stops new approvals. It does not revoke sessions they already approved.
- Someone who knows a username can use up its attempts and delay that person's sign-in. The limit is per replica and resets on restart.
- There is no MFA.
