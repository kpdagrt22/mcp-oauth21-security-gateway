# Helm chart

Runs the gateway in Kubernetes 1.30 or newer. You need a PostgreSQL database, a [policy](../../../README.md#the-policy-behind-it) and an MCP server that the cluster can reach.

## Install

1. Put the address of the database, `postgres://user:password@host:5432/gateway`, into `database-url.txt` and the [approvers](../../../docs/reference.md#approvers) into `approvers.json`. Then create the Secret:

   ```bash
   key() { openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n'; }

   kubectl create namespace mcp-gateway
   kubectl -n mcp-gateway create secret generic gateway-secrets \
     --from-file=GATEWAY_DATABASE_URL=database-url.txt \
     --from-literal=GATEWAY_JWT_PRIVATE_KEY="$(key)" \
     --from-literal=GATEWAY_TRACE_KEK="$(key)" \
     --from-file=GATEWAY_APPROVERS=approvers.json
   ```

   Keep a copy of `GATEWAY_TRACE_KEK`: without it, nobody can read the audit trail.

2. Install the chart:

   ```bash
   helm install gateway oci://ghcr.io/kpdagrt22/charts/mcp-oauth21-security-gateway \
     --version 0.5.0 --namespace mcp-gateway \
     --set issuer=https://mcp.example.com \
     --set upstreamUrl=http://my-mcp-server.tools.svc.cluster.local:8080/mcp \
     --set-file policy=policy.json \
     --set 'clients[0].client_id=https://claude.ai/oauth/claude-code-client-metadata' \
     --set 'clients[0].agent=support-triage'
   ```

3. Make the gateway reachable at the address in `issuer`, with TLS. The chart can create an Ingress for it (`ingress.enabled=true`).

   For [mTLS certificate-bound tokens](../../../docs/sender-constrained-tokens.md), the gateway itself must verify the client certificate: create a Secret with `tls.crt`, `tls.key` and (if used) `ca.crt`, set `tls.secretName` and `tls.clientCA`, and configure `GATEWAY_MTLS_CLIENTS` and the other sender-constraint settings in `env`. The probes switch to HTTPS automatically. A TLS-terminating Ingress or load balancer cannot be used for certificate-bound tokens; configure TLS passthrough on that path instead.

4. [Connect a client](../../../docs/connect-a-client.md). `clients` above lets Claude Code connect as the agent `support-triage`, which has to be in your policy.

## Good to know

- **Settings:** [`values.yaml`](values.yaml) explains each one. Everything else from the [reference](../../../docs/reference.md#configuration) goes into `env`, for example `--set env.GATEWAY_UPSTREAM_TIMEOUT=12s`.
- **Several pods work,** because sessions and [rate limits](../../../docs/reference.md#rate-limits) are in the database.
- **A new policy** restarts the pods with `helm upgrade`, one after the other and without losing a request. If the policy is invalid, the new pods do not start and the old ones keep running.
- **Several MCP servers:** use `servers` instead of `upstreamUrl`, `policy` and `approvedTools`. Each one has its own address, for example `https://mcp.example.com/mcp/github`. See [Several MCP servers](../../../docs/reference.md#several-mcp-servers).

  ```bash
  helm install gateway oci://ghcr.io/kpdagrt22/charts/mcp-oauth21-security-gateway \
    --namespace mcp-gateway --set issuer=https://mcp.example.com \
    --set servers.github.url=http://github-mcp.tools.svc.cluster.local:8080/mcp \
    --set-file servers.github.policy=github.json \
    --set servers.tickets.url=http://tickets-mcp.tools.svc.cluster.local:8080/mcp \
    --set-file servers.tickets.policy=tickets.json
  ```

- **Try the policy first:** with `--set env.GATEWAY_TRIAL_MODE=true`, nothing is blocked, and the audit trail shows what would be. See [Trial mode](../../../docs/reference.md#trial-mode).
- **Block tools that change:** add `--set-file approvedTools=tools.json`. [Approved tools](../../../docs/reference.md#approved-tools) explains how to create the file. To compare it with the MCP server later, run `/app/gateway tools` in a pod.
- **Changed secrets** need a restart: `kubectl -n mcp-gateway rollout restart deployment`.
- **The audit key in AWS KMS:** `--set env.GATEWAY_TRACE_KMS_KEY=<ARN>` instead of `GATEWAY_TRACE_KEK` in the Secret. The gateway then needs a role: with EKS Pod Identity, for the service account of the gateway, and with IRSA, in `serviceAccountAnnotations`. See [the permissions](../../../docs/reference.md#the-audit-key-in-aws-kms).
- **New keys** need three changes, so that no session ends: [Replace the keys](../../../docs/reference.md#replace-the-keys).
- **Read the audit trail** with `kubectl -n mcp-gateway exec deployment/gateway-mcp-oauth21-security-gateway -- /app/gateway audit -since 24h`. See [the options](../../../docs/reference.md#read-the-audit-trail).
- **An agent does something wrong?** The [runbook](../../../docs/runbook.md) has the commands to stop it.
- **Metrics** have their own Service, so that they are not public when the gateway is. For Prometheus, set `serviceMonitor.enabled=true`.
- **Company login:** put `GATEWAY_OIDC_ISSUER` and `GATEWAY_OIDC_CLIENT_ID` into `env`, and `GATEWAY_OIDC_CLIENT_SECRET` into the Secret. With a network policy, also allow the way to your identity provider. See [Company login](../../../docs/reference.md#company-login).
- **Company access:** with `companyAccess`, your identity provider decides who may use which agent, and nobody approves anything in the browser. With a network policy, also allow the way to the provider. See [Company access](../../../docs/reference.md#company-access).
- **External Secrets** can fill the Secret instead of step 1, see `externalSecret`.

## Network policy

With `networkPolicy.enabled=true`, only the listed peers reach the gateway, and the gateway reaches only DNS and what you list:

```yaml
networkPolicy:
  enabled: true
  clients:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: ingress-nginx
  metrics:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: monitoring
  egress:
    - to:
        - ipBlock:
            cidr: 10.0.0.0/16
      ports:
        - port: 5432
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: tools
      ports:
        - port: 8080
```

This matters most for the MCP server: an agent that reaches it directly goes around the gateway. Give the MCP server a policy of its own that admits only the gateway's pods.

## Tests

`scripts/test-chart.sh` installs the chart with two pods and a network policy in a [kind](https://kind.sigs.k8s.io/) cluster and runs the demo from the main README against it. CI does this for every pull request. The Ingress, autoscaling, External Secrets and Prometheus parts are only checked against their schemas.
