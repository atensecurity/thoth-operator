#!/usr/bin/env bash
# Lint the Helm chart, render it under several value sets, validate every render against the
# Kubernetes schemas, and check that the values schema rejects bad input. Uses local helm and
# kubeconform when present, otherwise the same tools from pinned container images.
set -euo pipefail
cd "$(dirname "$0")/.."

HELM_IMAGE="alpine/helm@sha256:a3b9d617c0c30a6c488cebb429c4ba83995a26dc2184599af5fd408a361b2e67"
KUBECONFORM_IMAGE="ghcr.io/yannh/kubeconform@sha256:faffaf43f95aa6425306e1ab8d6fcad72acb9049158f38e574c085ea1ec0f64e"
K8S_VERSION="${K8S_VERSION:-1.34.0}"

if command -v helm >/dev/null 2>&1; then
  CHART="charts/thoth-operator"
  helm_run() { helm "$@"; }
else
  CHART="/charts/thoth-operator"
  helm_run() { docker run --rm -v "$PWD/charts":/charts:ro "$HELM_IMAGE" "$@"; }
fi
if command -v kubeconform >/dev/null 2>&1; then
  conform() { kubeconform "$@"; }
else
  conform() { docker run --rm -i "$KUBECONFORM_IMAGE" "$@"; }
fi

fail=0
echo "== helm lint --strict"
helm_run lint "$CHART" --strict || fail=1

render_ok() {
  local name="$1"; shift
  if ! out="$(helm_run template rel "$CHART" -n thoth-system "$@" 2>&1)"; then
    echo "FAIL [$name]: render failed: $(echo "$out" | tail -2)"; fail=1; return
  fi
  # ServiceMonitor is a CRD with no schema in the default catalogue, so unknown kinds are skipped.
  if echo "$out" | conform -strict -ignore-missing-schemas -summary -kubernetes-version "$K8S_VERSION" >/tmp/conform.out 2>&1; then
    echo "ok   [$name] $(tail -1 /tmp/conform.out)"
  else
    echo "FAIL [$name]: $(cat /tmp/conform.out)"; fail=1
  fi
}

echo "== render and validate"
render_ok default
render_ok two-namespaces --set 'watchNamespaces={team-a,team-b}'
render_ok cluster-wide --set rbac.clusterWide=true
render_ok pinned-secret-names --set 'rbac.secrets.pinnedNames={thoth-admin-token}'
render_ok all-optional --set networkPolicy.enabled=true --set podDisruptionBudget.enabled=true \
  --set replicaCount=2 --set serviceMonitor.enabled=true
render_ok cloud-identity --set-string 'serviceAccount.annotations.eks\.amazonaws\.com/role-arn=arn:aws:iam::111122223333:role/r' \
  --set-string 'podLabels.azure\.workload\.identity/use=true'

reject() {
  local name="$1"; shift
  if helm_run template rel "$CHART" -n thoth-system "$@" >/dev/null 2>&1; then
    echo "FAIL [$name]: the values schema accepted bad input"; fail=1
  else
    echo "ok   [rejects: $name]"
  fi
}

echo "== the values schema rejects bad input"
reject "invalid namespace name" --set 'watchNamespaces={Bad_NS}'
reject "unknown key (typo)" --set replicaCnt=2
reject "replicaCount 0" --set replicaCount=0
reject "bad pullPolicy" --set image.pullPolicy=Sometimes
reject "duplicate namespaces" --set 'watchNamespaces={a,a}'

echo "== least privilege in the rendered default chart"
rendered="$(helm_run template rel "$CHART" -n thoth-system)"
if echo "$rendered" | grep -q "kind: ClusterRole"; then
  echo "FAIL: the default chart renders a ClusterRole (cluster-wide access must be opt-in)"; fail=1
else
  echo "ok   [no ClusterRole by default]"
fi

exit "$fail"
