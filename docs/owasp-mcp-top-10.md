# The gateway and the OWASP MCP Top 10

Which risk, which protection, which test, and what is left for you. For security teams that compare the gateway with a list of risks.

The list is the [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/) of 2025, as of December 2026. OWASP still calls it a beta. **This is our own assessment.** Nobody from OWASP, and nobody outside this project, has checked it.

| Risk | Does the gateway help? | The biggest gap |
| --- | --- | --- |
| [MCP01](#mcp01-token-mismanagement-and-secret-exposure) Token mismanagement and secret exposure | Partly | A secret in the result of a tool reaches the agent, unless your policy names the field |
| [MCP02](#mcp02-privilege-escalation-via-scope-creep) Privilege escalation via scope creep | Mostly | Nobody is asked before a single risky call |
| [MCP03](#mcp03-tool-poisoning) Tool poisoning | Partly | A tool that was harmful from the start |
| [MCP04](#mcp04-software-supply-chain-attacks-and-dependency-tampering) Supply chain attacks | No | It knows nothing about the software of your MCP server |
| [MCP05](#mcp05-command-injection-and-execution) Command injection | A little | It does not search arguments for dangerous text |
| [MCP06](#mcp06-intent-flow-subversion) Intent flow subversion (prompt injection) | It limits the damage | It does not notice the attack |
| [MCP07](#mcp07-insufficient-authentication-and-authorization) Insufficient authentication and authorization | Mostly | A stolen access token works until it expires |
| [MCP08](#mcp08-lack-of-audit-and-telemetry) Lack of audit and telemetry | Mostly | It sees calls of tools, not the prompts behind them |
| [MCP09](#mcp09-shadow-mcp-servers) Shadow MCP servers | No | It does not find servers that you do not know |
| [MCP10](#mcp10-context-injection-and-over-sharing) Context injection and over-sharing | A little | It has no control over the memory of an agent |

**All of this needs three things from you.** [The guide for the first two weeks](first-two-weeks.md) leads you there.

1. Agents have no other way to the MCP server. The gateway cannot protect what goes around it.
2. [Trial mode](reference.md#trial-mode) is off. While it is on, the policy blocks nothing.
3. There is a file of [approved tools](reference.md#approved-tools). Without it, nothing in MCP03 applies.

Each protection below names the test that proves it. A test in CI checks that these tests exist.

## MCP01: Token mismanagement and secret exposure

| Protection | Test |
| --- | --- |
| Access tokens expire, by default after 15 minutes, and are good for one agent and one server | [`TestAuthenticatorRejectsInvalidTokens`](../internal/policy/middleware_test.go), [`TestLoadDefaults`](../internal/config/config_test.go) |
| If somebody uses an old refresh token again, the whole session ends | [`TestRefreshTokenReuseRevokesWholeFamily`](../internal/oauth/service_test.go) |
| One command ends all sessions of an agent at once, including access tokens already issued | [`TestListAndEndSessions`](../internal/store/postgres/sessions_test.go), [`TestEndSessionsCatchesClientsInTheMiddleOfARequest`](../internal/store/postgres/sessions_test.go) |
| The signing key and the audit key can be replaced while agents work. A stolen signing key is worthless at once | [`TestReplaceKeysWhileGatewaysRun`](../cmd/gateway/keys_test.go) |
| With [the audit key in AWS KMS](reference.md#the-audit-key-in-aws-kms), not even the gateway can read the audit trail | [`TestAuditKeyInKMS`](../cmd/gateway/kms_test.go) |
| Agents do not get the fields of a result that [your policy hides](reference.md#hide-fields-in-results). If the gateway cannot find the fields, they get nothing of the result | [`TestHiddenFieldsReachNeitherAgentNorAuditTrail`](../internal/server/hide_test.go), [`TestResultsWithoutFieldsAreWithheld`](../internal/guardrails/hide_test.go) |
| The MCP server never gets the token of the agent | [`TestMCPToolsCallAllowedRedactsTraceButForwardsOriginal`](../internal/server/mcp_test.go) |
| Known forms of secrets and personal data are removed from the audit trail before it is encrypted | [`TestRedactorScrubsPIIAndSecrets`](../internal/guardrails/redact_test.go), [`TestMCPToolsCallAllowedRedactsTraceButForwardsOriginal`](../internal/server/mcp_test.go) |

**Not covered:**

- **The gateway does not search results for secrets.** If a tool returns a password in a field that your policy does not name, or in a sentence, the model has it.
- Secrets in an unusual form stay in the audit trail, unless your policy removes the argument.
- The key that signs tokens is an environment variable. Whoever reads it can issue tokens until you [replace it](reference.md#replace-the-keys).
- Secrets that are stored in the MCP server or in the client

## MCP02: Privilege escalation via scope creep

| Protection | Test |
| --- | --- |
| What the policy does not allow is refused | [`TestAuthorizeExamplePolicy`](../internal/policy/policy_test.go), [`TestMCPToolsCallPolicyDenied`](../internal/server/mcp_test.go) |
| A rule that denies always wins | [`TestExplicitDenyOverridesAllowRegardlessOfOrder`](../internal/policy/policy_test.go), and [`FuzzPolicy`](../internal/policy/fuzz_test.go) with random policies |
| Rules can depend on the arguments, for example an upper limit or only the agent's own tenant | [`TestAuthorizeExamplePolicy`](../internal/policy/policy_test.go), [`TestNumericUpperLimitFailsClosed`](../internal/policy/policy_test.go) |
| Agents see only the tools that they may call | [`TestMCPToolsListShowsOnlyCallableTools`](../internal/server/mcp_test.go), and [`FuzzToolList`](../internal/server/toollist_test.go) with random lists |
| A token with more scopes than the policy gives the agent is refused | [`TestAuthenticatorRejectsInvalidTokens`](../internal/policy/middleware_test.go) |
| The policy is a file for your version control. CI can check it, and the gateway does not start with an invalid one | [`TestCheckPolicyCLI`](../cmd/gateway/main_test.go), [`TestLoadRejectsInvalidPolicies`](../internal/policy/policy_test.go) |
| [A report](reference.md#unused-permissions) shows which permissions an agent does not use | [`TestPermissionsCommand`](../cmd/gateway/permissions_test.go), [`TestToolUse`](../internal/audit/tooluse_test.go) |

**Not covered:**

- **No approval of a single call.** A person approves the agent once, not each refund.
- No permissions that end by themselves on a certain day

## MCP03: Tool poisoning

| Protection | Test |
| --- | --- |
| Agents get the definition of a tool that you have approved, or nothing | [`TestChangedToolIsHiddenAndRefused`](../internal/server/approvedtools_test.go) |
| A change is also found if no agent asks for the list | [`TestChangeIsFoundWithoutToolsList`](../internal/server/approvedtools_test.go) |
| If the gateway cannot check the tools, it refuses the call | [`TestCallIsRefusedIfTheToolsCannotBeChecked`](../internal/server/approvedtools_test.go) |
| The `instructions` of the server, which many clients put into the system prompt, only reach agents if you have approved this text | [`TestOnlyApprovedInstructionsReachAgents`](../internal/server/approvedtools_test.go) |
| A server cannot hide a second list of tools in its answer | [`TestSecondToolListIsRemoved`](../internal/server/approvedtools_test.go) |
| The file shows characters that you would not see otherwise | [`TestRenderIsEasyToReview`](../internal/tools/approved_test.go) |

**Not covered:**

- **A tool that was harmful from the start,** if you approve it. The gateway does not judge the text.
- A server that keeps the definition but does something else
- Harmful text in results, see [MCP06](#mcp06-intent-flow-subversion)
- The approval is not a signature. Whoever can change the file can approve a tool, so protect it with reviews in your version control.

## MCP04: Software supply chain attacks and dependency tampering

This risk is about the software of your MCP servers and clients. **The gateway does not check it.** If an update changes the definition of a tool, you notice it, see [MCP03](#mcp03-tool-poisoning). A backdoor that leaves the definition as it is stays unnoticed.

The gateway is itself a part of your supply chain:

| Protection | Test |
| --- | --- |
| You can [check](check-a-release.md) that a release was built from this repository, and what is inside | [`release.yml`](../.github/workflows/release.yml) signs the image, the chart, the binaries and the lists of components, and then checks them |
| You can build a released binary again, and get the same file | `release.yml` runs [`rebuild-release.sh`](../scripts/rebuild-release.sh) |
| Each pull request is searched for secrets, for known vulnerabilities in Go modules, and for security problems in the code | [`ci.yml`](../.github/workflows/ci.yml) runs Gitleaks and govulncheck, and [`codeql.yml`](../.github/workflows/codeql.yml) CodeQL |

The releases have signatures since 0.1.0, and a list of components from the one after 0.4.1 on.

**Not covered:** you can build the binaries again and compare them, but not the image. One person maintains this project, so changes have no review by a second one.

## MCP05: Command injection and execution

The gateway runs no commands. It can only limit what reaches the tool that does.

| Protection | Test |
| --- | --- |
| A rule can allow a list of values for an argument, and nothing else | [`TestEvalConditionOperatorsAndPaths`](../internal/policy/condition_test.go) |
| Requests that two programs could read differently are refused | [`FuzzToolCall`](../internal/guardrails/jsonrpc_fuzz_test.go) with random requests, [`TestParseRPCRequestRejectsAmbiguousJSON`](../internal/guardrails/strictjson_test.go), [`TestNamesInOtherLetterCaseAreNotForwarded`](../internal/server/client_compat_test.go), [`TestMCPHeaderMismatchIsNotForwarded`](../internal/server/client_compat_test.go) |

**Not covered:**

- **No search for dangerous text,** such as `; rm -rf`. If an argument may contain any text, the tool has to handle it safely.
- No patterns in rules, only fixed values and limits for numbers
- No sandbox. Run the MCP server with as few rights as possible.

## MCP06: Intent flow subversion

Here, a text that the agent reads turns it against its user. This is prompt injection. **The gateway does not prevent it and does not notice it.** What it does: the agent can do no more than the policy allows, even if it obeys the attacker.

| Protection | Test |
| --- | --- |
| A misled agent gets the same refusals as any other | [`TestMCPToolsCallPolicyDenied`](../internal/server/mcp_test.go) |
| Resources and prompts are refused, so only tools can bring in foreign text | [`TestMCPServesOnlyTools`](../internal/server/mcp_test.go) |
| Rate limits slow down an agent that suddenly makes many calls | [`TestMCPToolRateLimit`](../internal/server/mcp_test.go), [`TestGatewaysShareRateLimits`](../cmd/gateway/ratelimit_test.go) |

**Not covered:**

- **A call that the policy allows goes through, whoever had the idea.** So do not give one agent both: a tool that reads foreign text, and a tool that sends data out.
- It does not know what the user wanted, and does not compare the calls with it.
- It does not search results for hidden instructions.

## MCP07: Insufficient authentication and authorization

| Protection | Test |
| --- | --- |
| Without a valid token there is no access. The gateway checks the token and its session with every request | [`TestMCPAuthenticationRequired`](../internal/server/mcp_test.go), [`TestAuthenticatorRejectsInvalidTokens`](../internal/policy/middleware_test.go) |
| An agent gets access only after a person has signed in and approved it | [`TestAuthorizePostRejectsMissingOrWrongSignIn`](../internal/oauth/consent_test.go) |
| That person can use the company login. Forged and foreign logins are refused | [`TestKeycloakSignIn`](../internal/oauth/keycloak_test.go), [`TestCompanySignInRefusesIdentity`](../internal/oauth/company_test.go) |
| Instead of an approval, the company's identity provider can decide. Forged, foreign and used statements are refused, and so is a client that does not prove who it is | [`TestCompanyAccessChecksTheStatement`](../internal/oauth/company_access_test.go), [`TestStatementWorksOnlyOnce`](../internal/oauth/company_access_test.go), [`TestClientAssertionIsChecked`](../internal/oauth/client_auth_test.go) |
| Guessing passwords is limited | [`TestApproversLimitAttemptsPerUsername`](../internal/oauth/approvers_test.go) |
| An intercepted authorization code is useless without its secret (PKCE), and works only once | [`TestAuthorizationCodeExchangeFailures`](../internal/oauth/service_test.go), [`TestAuthorizationCodeReplayRevokesIssuedFamily`](../internal/oauth/service_test.go) |
| The policy decides about each call, not once per session | [`TestAuthorizeExamplePolicy`](../internal/policy/policy_test.go) |

**Not covered:**

- **A stolen access token works until it expires,** by default 15 minutes at most, or until you end the session. It is not tied to a device (no mTLS or DPoP).
- The gateway does not sign in to the MCP server. If the server wants a token, you need a [small proxy](../examples/github/compose.yaml) that adds it.
- With an approval, the records name the agent and the person who approved it, not the person who typed the prompt. With [company access](reference.md#company-access), they name the person who signed in to the client.

## MCP08: Lack of audit and telemetry

| Protection | Test |
| --- | --- |
| Allowed, refused and failed calls are recorded, even if the agent hangs up | [`TestMCPFailedCallIsRecorded`](../internal/server/mcp_test.go), [`TestRecordIsStoredIfTheAgentHangsUp`](../internal/audit/audit_test.go) |
| Without a record, nobody is approved, and no result goes to the agent | [`TestAuthorizeRecordsApproverAndFailsWithoutAudit`](../internal/oauth/consent_test.go), [`TestMCPUpstreamFailuresAndAuditFailures`](../internal/server/mcp_test.go) |
| Records are encrypted, and the database refuses to change or delete them | [`TestRecorderEncryptsAndDecryptsRoundTrip`](../internal/audit/audit_test.go), [`TestPostgresMigrationsStoreAndAppendOnlyAudit`](../internal/store/postgres/postgres_integration_test.go) |
| If the administrator of the database does it anyway, one command finds it | [`TestVerifyFindsManipulatedRecords`](../internal/store/postgres/audit_chain_test.go), [`TestVerifyFindsTheCutOffEnd`](../internal/audit/verify_test.go) |
| Old records can move to an archive, and nobody can use that to hide a deletion | [`TestArchive`](../internal/store/postgres/archive_test.go), [`TestArchiveHidesNoDeletion`](../internal/audit/archive_test.go) |
| Each decision is also a line of JSON for your SIEM, without arguments | [`TestRecordLogsTheDecisionWithoutArguments`](../internal/audit/export_test.go) |
| Traces with OpenTelemetry and metrics for Prometheus | [`TestMCPTraceparentPropagationSpansAndMetrics`](../internal/server/observability_test.go) |

**Not covered:**

- **Only calls, not reasons.** The gateway does not see the prompt or what the model thought.
- No alerts, and no idea of what is normal. The guide has [alerts to start with](first-two-weeks.md#7-connect-your-siem) for your SIEM.
- If the database fails in the middle of a call, the agent gets an error, but the MCP server may already have done the work. The record is then missing, but [the log has a line about it](reference.md#if-the-database-fails).
- Nothing deletes old records by itself. You decide when to [move them to an archive](reference.md#keep-old-records-somewhere-else).

## MCP09: Shadow MCP servers

**The gateway does not find MCP servers that you do not know,** and it cannot stop anybody from starting one. For that, you need an inventory, and a search of your network and of the settings of your clients.

It can make the official way the easy one, and close the direct way to the servers that you know:

| Protection | Test |
| --- | --- |
| The Helm chart has a network policy for the gateway. In a cluster, other pods do not reach it | [`test-chart.sh`](../scripts/test-chart.sh), "Check the network policy" |

**Not covered:** the direct way to the MCP server. It needs a network policy of its own, which the chart does not create.

## MCP10: Context injection and over-sharing

This risk is about the memory of agents: what one user or task leaves behind reaches another one. That memory is in the client, so the gateway has little influence on it.

| Protection | Test |
| --- | --- |
| A rule can limit an agent to its own tenant, so it does not get foreign data in the first place | [`TestAuthorizeExamplePolicy`](../internal/policy/policy_test.go) |
| Only the sign-in that started a session of the MCP server can use it, even if another agent knows its ID | [`TestSessionBelongsToOneSignIn`](../internal/server/sessions_test.go) |
| Tokens of one agent do not work for another one | [`TestAuthenticatorRejectsInvalidTokens`](../internal/policy/middleware_test.go) |

**Not covered:**

- **What the client keeps, for how long, and whom it shows it to**
- Personal data in results reaches the agent, except for the fields that [your policy hides](reference.md#hide-fields-in-results).
- What the MCP server itself keeps for all its users, outside of sessions

## Something wrong or missing?

A claim that is not true is a bug. Please [open an issue](https://github.com/kpdagrt22/mcp-oauth21-security-gateway/issues/new/choose), or report a vulnerability [in private](../SECURITY.md).
