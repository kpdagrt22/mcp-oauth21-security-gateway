#!/usr/bin/env bash
# Installs the Helm chart in a throwaway kind cluster, runs the README demo
# against it and tries to get around its network policy. Needs Docker, kind,
# kubectl, Helm and jq.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
CHART="deploy/helm/mcp-oauth21-security-gateway"
CLUSTER="gateway-chart-test"
GATEWAY="gateway-mcp-oauth21-security-gateway"
POSTGRES="mirror.gcr.io/library/postgres:16-alpine" # Docker Hub limits downloads
KUBECONFORM="ghcr.io/yannh/kubeconform:v0.8.0@sha256:faffaf43f95aa6425306e1ab8d6fcad72acb9049158f38e574c085ea1ec0f64e"
# GitHub limits downloads per address, which CI machines share. These are copies. The
# server sometimes answers 403 for a file that does not exist, which kubeconform takes
# as an error. So the template asks the right source: the first one for what is part of
# Kubernetes, the second one for all other groups.
SCHEMAS='https://cdn.jsdelivr.net/gh/{{if eq .Group "v1" "apps" "autoscaling" "policy" "networking.k8s.io"}}yannh/kubernetes-json-schema@master/{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}{{else}}datreeio/CRDs-catalog@6e41066928e40c53fca051e347546547ec96bb43/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}{{end}}.json'
values=(--values deploy/helm/test/values.yaml --set-file policy=configs/policy.example.json
  --set-file approvedTools=deploy/helm/test/tools.json)

work="$(mktemp -d)"
export KUBECONFIG="${work}/kubeconfig"

cleanup() {
  local code=$?
  if [[ ${code} -ne 0 && -f "${KUBECONFIG}" ]]; then
    kubectl get pods -o wide || true
    kubectl get events --sort-by=.lastTimestamp | grep -v Normal | tail -20 || true
    kubectl logs "deployment/${GATEWAY}" --tail=20 || true
  fi
  kind delete cluster --name "${CLUSTER}"
  rm -rf "${work}"
  exit "${code}"
}
trap cleanup EXIT

step() { echo; echo "==> $*"; }
key() { openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n'; }

step "Check the chart"
helm lint --strict "${CHART}" "${values[@]}"
helm template gateway "${CHART}" "${values[@]}" --values deploy/helm/test/all-options.yaml > "${work}/manifests.yaml"
several=(--values deploy/helm/test/values.yaml --set upstreamUrl=
  --set servers.tickets.url=http://upstream:9000/mcp --set servers.archive.url=http://archive.invalid/mcp
  --set-file servers.tickets.policy=configs/policy.example.json --set-file servers.archive.policy=configs/policy.example.json
  --set-file servers.tickets.approvedTools=deploy/helm/test/tools.json --set servers.archive.trialMode=true)
{ echo ---; helm template gateway "${CHART}" "${several[@]}"; } >> "${work}/manifests.yaml"
for mistake in upstreamUrl=http://upstream:9000/mcp servers.tickets.approvedtools=x servers.other.url=http://other/mcp; do
  if helm template gateway "${CHART}" "${several[@]}" --set "${mistake}" > /dev/null 2>&1; then
    echo "error: the chart accepts ${mistake} with a list of servers" >&2
    exit 1
  fi
done
check_schemas() {
  docker run --rm -i --volume "${work}/schemas:/schemas" "${KUBECONFORM}" \
    -cache /schemas -strict -summary \
    -schema-location "${SCHEMAS}" < "${work}/manifests.yaml"
}
install -d -m 777 "${work}/schemas"
check_schemas || { sleep 20; check_schemas; } # downloads only what is missing

step "Start a cluster with the gateway, a database and a mock MCP server"
docker build --quiet --tag mcp-gateway:chart-test .
docker build --quiet --tag mcp-gateway-demo:chart-test --file demo/Dockerfile .
kind create cluster --name "${CLUSTER}" --wait 2m \
  --image kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed
kind load docker-image --name "${CLUSTER}" mcp-gateway:chart-test mcp-gateway-demo:chart-test
kubectl apply -f deploy/helm/test/dependencies.yaml
# The password of the approver is "demo-only", as in demo/compose.yaml.
kubectl create secret generic gateway-secrets \
  --from-literal=GATEWAY_DATABASE_URL="postgres://postgres:test-only@postgres:5432/postgres?sslmode=disable" \
  --from-literal=GATEWAY_JWT_PRIVATE_KEY="$(key)" \
  --from-literal=GATEWAY_TRACE_KEK="$(key)" \
  --from-literal=GATEWAY_APPROVERS='[{"username":"demo","agents":["support-triage"],"password_hash":"$2y$10$aRPH9yw5rt9jwCpimtKUGOzaFwq4qjYWXON673FugMjhloyKDIQGG"}]'
kubectl rollout status deployment/postgres --timeout=2m
helm install gateway "${CHART}" "${values[@]}" --wait --timeout 3m

step "Run the demo against it"
kubectl run demo --rm -i --restart=Never --labels=app=demo --image=mcp-gateway-demo:chart-test \
  --env="DEMO_GATEWAY_URL=http://${GATEWAY}:8080" --env=DEMO_USERNAME=demo --env=DEMO_PASSWORD=demo-only \
  --env="DEMO_DATABASE_URL=postgres://postgres:test-only@postgres:5432/postgres?sslmode=disable" \
  --command -- /app/demo

step "Compare the approved tools with the MCP server"
kubectl exec "deployment/${GATEWAY}" -- /app/gateway tools

step "Read the audit trail"
kubectl exec "deployment/${GATEWAY}" -- /app/gateway audit -since 1h > "${work}/audit.jsonl"
jq -r 'select(.trace.tool) | [.event_type, .trace.tool, .trace.reason] | @tsv' "${work}/audit.jsonl"
denied="$(jq -r 'select(.event_type == "mcp.tool.denied") | .trace.tool' "${work}/audit.jsonl" | sort | xargs)"
if [[ "${denied}" != "billing.refund tickets.read" ]]; then
  echo "error: the audit trail has these denied calls: ${denied}" >&2
  exit 1
fi

step "List the sessions"
# The demo ends its own session with a stolen refresh token.
kubectl exec "deployment/${GATEWAY}" -- /app/gateway sessions | grep "No active sessions"

step "Check that no audit record of the two pods is missing"
kubectl logs --selector app.kubernetes.io/instance=gateway --tail=-1 |
  kubectl exec -i "deployment/${GATEWAY}" -- /app/gateway audit -verify -log -

step "Check the network policy"
kubectl run other --labels=app=other --image="${POSTGRES}" --command -- sleep infinity
kubectl run monitoring --labels=app=monitoring --image="${POSTGRES}" --command -- sleep infinity
kubectl wait pod/other pod/monitoring --for=condition=Ready --timeout=1m
fetch() { kubectl exec "$1" -- wget -q -T 5 -O - "http://$2"; }
expect_blocked() {
  if fetch "$1" "$2" >/dev/null 2>&1; then
    echo "error: the pod $1 can reach $2" >&2
    return 1
  fi
  echo "The pod $1 cannot reach $2"
}
fetch monitoring "${GATEWAY}-metrics:9090/metrics" >/dev/null
echo "The pod monitoring can read the metrics"
expect_blocked monitoring "${GATEWAY}:8080/healthz"
expect_blocked other "${GATEWAY}:8080/healthz"
expect_blocked other "${GATEWAY}-metrics:9090/metrics"

step "Upgrade to a broken policy, which must not replace the running pods"
echo '{}' > "${work}/broken.json"
helm upgrade gateway "${CHART}" --values deploy/helm/test/values.yaml --set-file policy="${work}/broken.json"
if kubectl rollout status "deployment/${GATEWAY}" --timeout=20s; then
  echo "error: the gateway started with a broken policy" >&2
  exit 1
fi
kubectl label pod other app=demo --overwrite
fetch other "${GATEWAY}:8080/readyz"

step "Upgrade to two MCP servers without losing a request"
kubectl exec other -- sh -c 'for i in 1 2 3 4; do
  while [ ! -e /tmp/stop ]; do
    if wget -q -T 5 -O /dev/null "$0"; then echo answered; else echo lost; fi
    sleep 0.05
  done &
done; wait' "http://${GATEWAY}:8080/healthz" > "${work}/requests" 2>&1 &
requests=$!
helm upgrade gateway "${CHART}" "${several[@]}" --wait --timeout 3m
sleep 10 # until the old pods are gone
kubectl exec other -- touch /tmp/stop
wait "${requests}"
sort "${work}/requests" | uniq -c
if grep -q -v '^answered$' "${work}/requests" || ! grep -q '^answered$' "${work}/requests"; then
  echo "error: the upgrade lost requests" >&2
  exit 1
fi
for server in tickets archive; do
  fetch other "${GATEWAY}:8080/.well-known/oauth-protected-resource/mcp/${server}" | grep -F "/mcp/${server}\""
done
kubectl exec "deployment/${GATEWAY}" -- /app/gateway tools -server tickets

echo
echo "The chart works."
