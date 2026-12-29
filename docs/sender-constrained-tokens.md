# Sender-constrained tokens (DPoP and mTLS)

A bearer token works for anybody who steals it. Sender-constrained tokens bind an access token to a key or certificate that stays with the client:

- **DPoP (RFC 9449)** binds a token to a client-held asymmetric key. The public-key thumbprint is in the token's `cnf.jkt` claim. Every request presents a short-lived signed `DPoP` proof instead of only replaying the token.
- **mTLS (RFC 8705)** binds a token to a verified TLS client certificate. The certificate thumbprint is in `cnf.x5t#S256`. The same certificate must be presented when the token is issued, refreshed and used.

Both bindings can be used together. Plain bearer tokens remain the default for backwards compatibility; requirements are opt-in and can be enabled per client, per MCP server or globally.

## Require sender-constrained tokens

| Scope | Setting | Effect |
| --- | --- | --- |
| Every client and MCP server | `GATEWAY_REQUIRE_DPOP=true` | Refuses to issue an access token without a valid DPoP proof |
| Every client and MCP server | `GATEWAY_REQUIRE_MTLS=true` | Refuses to issue an access token without a verified TLS client certificate |
| One MCP server | `"requireDPoP": true` or `"requireMTLS": true` in `GATEWAY_SERVERS_PATH` | Applies to tokens for that server and to requests it receives; existing unbound tokens are rejected once configured |
| One client | `"require_dpop": true` in a `GATEWAY_CLIENTS` or `GATEWAY_COMPANY_ACCESS` client entry, or `require_dpop = true` in `oauth_clients` | Tokens for this client must be DPoP-bound |
| One client (mTLS client auth) | Entry in `GATEWAY_MTLS_CLIENTS` | The client authenticates with `tls_client_auth`; tokens it obtains are certificate-bound |
| DPoP nonce (optional, recommended for high assurance) | `GATEWAY_DPOP_REQUIRE_NONCE=true` | Requires a server nonce in proofs; clients first receive `400` or `401` with `DPoP-Nonce` and retry |

A token issued while a requirement is enabled carries the binding. If a requirement is added later, tokens issued earlier without the binding are refused; clients sign in again to get a bound token.

### mTLS listener and certificate identity

mTLS requires the gateway to terminate TLS itself:

```sh
GATEWAY_TLS_CERT_FILE=/etc/gateway/tls.crt
GATEWAY_TLS_KEY_FILE=/etc/gateway/tls.key
GATEWAY_TLS_CLIENT_CA_FILE=/etc/gateway/client-ca.crt
GATEWAY_MTLS_CLIENTS='[
  {"client_id":"support-triage-client","subject":"CN=support-triage-client","dns_names":["support-triage.example.test"],"uri_sans":["spiffe://example.test/support-triage"]}
]'
```

- The client CA bundle verifies client certificates (`VerifyClientCertIfGiven`); a certificate without a verified chain is ignored.
- A client listed in `GATEWAY_MTLS_CLIENTS` must present a verified certificate that matches all configured selectors (`subject`, `dns_names`, `uri_sans`). A `dns_names` or `uri_sans` list matches when at least one value matches.
- `GATEWAY_CLIENTS` can also mark a client `"require_dpop": true` without mTLS.
- **TLS-terminating proxies/load balancers:** the gateway does **not** trust `X-Forwarded-Client-Cert` or similar headers, because any client able to reach the gateway could forge them. Terminate TLS at the gateway (TCP/TLS passthrough at the load balancer) or use a deployment where the gateway sees the TLS connection. When a proxy terminates TLS, certificate-bound tokens are refused — this is fail-closed by design.
- Client certificates need the client-authentication extended key usage and must chain to `GATEWAY_TLS_CLIENT_CA_FILE`. The certificate thumbprint used in `cnf.x5t#S256` is the base64url (no padding) SHA-256 digest of the DER certificate.

## DPoP client requirements

A DPoP-capable client:

1. Generates an asymmetric key pair and keeps the private key local. Supported proof algorithms are `ES256`, `ES384`, `ES512`, `PS256`, `PS384`, `PS512`, `RS256`, `RS384`, `RS512` and `EdDSA` (advertised in `dpop_signing_alg_values_supported`).
2. Optionally sends `dpop_jkt` (the base64url SHA-256 JWK thumbprint) on `/oauth/authorize` to bind the authorization code to the key before the token request.
3. Sends a `DPoP` header on the token request:

   ```json
   {
     "typ": "dpop+jwt",
     "alg": "ES256",
     "jwk": {"kty":"EC","crv":"P-256","x":"...","y":"..."}
   }
   ```
   with payload claims `jti`, `htm` (`POST`), `htu` (the token endpoint URL) and `iat` (current Unix time). The header must be protected and must contain the public JWK; private key material, other header parameters and symmetric algorithms are rejected.
4. Stores the returned access token. When bound, `token_type` is `DPoP`; `access_token` contains `cnf.jkt`.
5. Calls `/mcp` with `Authorization: DPoP <access-token>` and a `DPoP` header whose proof has `htm` (`POST`), `htu` (the MCP server URL), `iat`, a fresh `jti`, and `ath` — the base64url SHA-256 hash of the access token. A stolen access token cannot be replayed without the private key, and a proof for one token cannot be used with another.
6. Refreshes with a DPoP proof from the same key. Refresh tokens issued from a DPoP-bound token are bound too; a different key or a missing proof is rejected with `invalid_dpop_proof`.
7. Handles nonces when `GATEWAY_DPOP_REQUIRE_NONCE=true`: a request without a valid nonce receives `error="use_dpop_nonce"` and a `DPoP-Nonce` header (at the token endpoint: HTTP 400 `use_dpop_nonce`; at `/mcp`: HTTP 401 with `WWW-Authenticate: DPoP ... error="use_dpop_nonce"`). Retry with the same request but a new proof containing that value in `nonce`. Proofs are single-use per key: reusing a `jti` is rejected.

The gateway stores `jti` replay records in shared PostgreSQL state, so a proof cannot be replayed at another gateway replica. Server nonces, when enabled, are derived from the configured token signing keys, so all replicas with the same key set accept them; after rotating signing keys, old nonces remain valid only while the old key is still in `GATEWAY_JWT_OTHER_KEYS`.

## Migration from bearer tokens

1. Update client SDKs/agents to send DPoP proofs (or configure client certificates) while the gateway is still issuing bearer tokens. A client may use DPoP for its own tokens without breaking other clients.
2. Enable the requirement for one client or one MCP server first and watch for `invalid_dpop_proof` rejections in audit/telemetry. For mTLS, make sure the load balancer passes TLS through and clients trust the gateway certificate.
3. Roll out the requirement to more clients/servers, then set `GATEWAY_REQUIRE_DPOP=true`/`GATEWAY_REQUIRE_MTLS=true` if needed.
4. Old unbound access tokens stay valid only until they expire (or until their refresh family is revoked) unless a server/global requirement rejects them immediately. Revoke sessions with `mcp-gateway sessions -end` if a token may have been stolen.
5. To roll back, remove the requirement; already-bound tokens continue to work with their proof/certificate, and new tokens can be unbound again. DPoP/mTLS support itself does not need to be disabled.

### Failure and security notes

- Invalid proofs, wrong keys/methods/URIs/hashes, replayed proofs, bearer downgrade attempts, expired tokens and certificate mismatches are rejected with `401` (`WWW-Authenticate` uses `DPoP` for DPoP failures) and never include the token or proof in the response body.
- DPoP and certificate bindings are recorded in the access token's `cnf` claim and in the session record; `mcp-gateway sessions` continues to show the session for revocation.
- mTLS private keys and DPoP private keys never leave the client. The gateway stores only the public-key thumbprint and the certificate thumbprint.
- Database migration `0008_token_binding` adds the binding columns (`dpop_jkt`, `cert_thumbprint`, `require_dpop`). Run the normal startup migration before enabling requirements.
