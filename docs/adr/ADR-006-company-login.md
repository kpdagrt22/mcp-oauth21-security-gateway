# ADR-006: Company Login for Approvers

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** @kpdagrt22

## Context

Approvers signed in with a password from `GATEWAY_APPROVERS` ([ADR-004](ADR-004-approver-sign-in.md)). There was no MFA, and somebody who left the company could approve agents until the setting changed.

## Decision

- Approvers sign in through an OpenID Connect provider if `GATEWAY_OIDC_ISSUER` is set. The gateway uses the authorization code flow with a client secret, PKCE, state and nonce.
- `GATEWAY_APPROVERS` then lists groups, or email addresses that the provider verified. Passwords are refused at startup.
- **The approval page comes after the sign-in,** and the person has to press "Approve". Otherwise a link could approve an agent in the background, because many people are always signed in at their provider.
- **The gateway keeps no login session.** The browser carries the state, encrypted with a key that is derived from the signing key:
  - a cookie with the original request while the person is at the provider, for 10 minutes at most
  - a ticket in the approval page with the person and the request that they saw, for 5 minutes at most
- The code is issued for the request in the ticket, not for form fields. The page is the only place with the ticket, so another website cannot approve on behalf of a person.
- The person's permissions are checked again when they press "Approve".
- The audit record contains the display name, the issuer and the permanent ID (`sub`) of the person.

## Alternatives

- **An authenticating proxy** such as oauth2-proxy in front of `/oauth/authorize`. No code here, but the gateway would have to trust a header, and a wrong network rule would let anyone approve.
- **State in the database.** It would allow each ticket to be used only once. The cookie and the ticket need no cleanup and no write before a person is known. Using a ticket twice repeats an approval of the same request by the same person, bound to the same PKCE challenge.
- **Passwords as a fallback** while the provider is down. This would be the way around MFA.
- **Groups from the UserInfo endpoint.** Some providers need it. It is one more request and one more thing to configure, so it waits until somebody needs it.

## Consequences

- MFA, sign-in rules and offboarding are those of the provider.
- While the provider is down, nobody can approve new clients. Existing sessions continue.
- An agent keeps its session when the person who approved it leaves.
- The provider is trusted: whoever controls it can approve agents.
- All replicas need the same signing key, which they need anyway. Changing it ends sign-ins that are in progress.
