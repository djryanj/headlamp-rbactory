#!/usr/bin/env bash
# Checks the analysis and its rules against a real API server, the same way every time: creates a
# kind cluster from hack/kind-rules.yaml, runs both checks on it and deletes it again.
#
#   npm run check:rules
#
# Needs Docker, kind, kubectl and openssl. Environment:
#   KEEP=1      keep the cluster afterwards, and reuse it next time
#   ROLES=200   random roles per seed
#   SEEDS="1 2 3"
set -euo pipefail
cd "$(dirname "$0")/.."

name=rbactory-rules
kubeconfig=$(mktemp)
cleanup() {
  rm -f "$kubeconfig"
  if [ -z "${KEEP:-}" ]; then kind delete cluster --name "$name"; fi
}

if kind get clusters | grep -qx "$name"; then
  kind get kubeconfig --name "$name" >"$kubeconfig"
  trap cleanup EXIT
else
  trap cleanup EXIT
  kind create cluster --name "$name" --config hack/kind-rules.yaml --kubeconfig "$kubeconfig"
fi

status=0
echo "== The rules' claims about Kubernetes"
node hack/verify-rules.mjs "$kubeconfig" || status=1
for seed in ${SEEDS:-1 2 3}; do
  echo "== The analysis against the authorizer, seed $seed"
  node hack/compare-rules.mjs "$kubeconfig" "${ROLES:-200}" "$seed" || status=1
done
exit $status
