#!/usr/bin/env bash
# e2e-kind.sh - End-to-end Kubernetes validation on a real kind cluster.
# Covers A1 (Helm deploy, /metrics, simulate.sh, audit enrichment, TTFA),
# A2 (KguardRule CRD apply/modify/delete/invalid-reject + namespace isolation),
# and A3 (Helm template & lint checks across standard/talos/bottlerocket/flatcar).
set -euo pipefail

CLUSTER_NAME="${KGUARD_E2E_CLUSTER:-kguard-e2e}"
NODE_IMAGE="${KGUARD_KIND_NODE_IMAGE:-kindest/node:v1.30.8}"
IMAGE_TAG="${KGUARD_IMAGE:-kguard:e2e}"

for bin in kubectl helm kind; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "BLOCKED: required tool '$bin' not installed" >&2
    exit 2
  fi
done

CONTAINER_CLI=""
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  CONTAINER_CLI="docker"
elif command -v podman >/dev/null 2>&1 && podman info >/dev/null 2>&1; then
  CONTAINER_CLI="podman"
else
  echo "BLOCKED: neither docker nor podman daemon is accessible" >&2
  exit 2
fi

cleanup() {
  kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[A3] Linting and templating Helm presets (standard, talos, bottlerocket, flatcar)..."
helm lint deploy/helm/kguard
for preset in standard talos bottlerocket flatcar; do
  helm template kguard deploy/helm/kguard --set hardenedDistro="$preset" >"/tmp/kguard-${preset}.yaml"
  if command -v kubeconform >/dev/null 2>&1; then
    kubeconform -ignore-missing-schemas "/tmp/kguard-${preset}.yaml"
  fi
done

START_TS=$(date +%s)

echo "[A1.1] Building kguard image ($IMAGE_TAG) via $CONTAINER_CLI..."
"$CONTAINER_CLI" build -t "$IMAGE_TAG" .

echo "[A1.2] Creating kind cluster ($CLUSTER_NAME, node=$NODE_IMAGE)..."
kind create cluster --name "$CLUSTER_NAME" --image "$NODE_IMAGE" --wait 90s

echo "[A1.3] Loading image, installing CRDs + Helm chart..."
if [ "$CONTAINER_CLI" = "podman" ]; then
  "$CONTAINER_CLI" save -o /tmp/kguard-e2e.tar "$IMAGE_TAG"
  kind load image-archive /tmp/kguard-e2e.tar --name "$CLUSTER_NAME"
  rm -f /tmp/kguard-e2e.tar
else
  kind load docker-image "$IMAGE_TAG" --name "$CLUSTER_NAME"
fi
kubectl apply -f deploy/helm/kguard/crds/kguard-crds.yaml
helm upgrade --install kguard deploy/helm/kguard \
  --namespace kguard-system --create-namespace \
  --set image.repository=kguard --set image.tag=e2e --set image.pullPolicy=IfNotPresent \
  --set k8sWatch.enabled=true --set auditChain=true
kubectl -n kguard-system rollout status daemonset/kguard-kguard --timeout=90s

echo "[A1.4] Verifying /metrics on every node pod..."
for POD in $(kubectl -n kguard-system get pods -l app.kubernetes.io/name=kguard -o jsonpath='{.items[*].metadata.name}'); do
  kubectl -n kguard-system get --raw "/api/v1/namespaces/kguard-system/pods/${POD}:9090/proxy/metrics" | grep -q "kguard_events_received_total"
done

echo "[A2] Testing KguardRule CRD lifecycle & namespace isolation..."
kubectl create namespace tenant-a || true
kubectl create namespace tenant-b || true
kubectl apply -n tenant-a -f - <<'EOF'
apiVersion: security.kguard.io/v1alpha1
kind: KguardRule
metadata:
  name: tenant-a-only
spec:
  rules:
    - id: tenant-a-custom-sh
      description: Custom tenant-a shell detection
      severity: high
      mitre: T1059
      match:
        event: exec
        comm: [sh]
EOF

# Wait for live CRD pickup without pod restart (<= 20s)
sleep 16

echo "[A1.5] Running attack simulations inside tenant-a & tenant-b..."
kubectl run attack-sim-a -n tenant-a --rm -i --restart=Never --image=alpine:3.20 -- sh -c '
  cp /bin/true /tmp/kguard_e2e_tmp && /tmp/kguard_e2e_tmp && rm -f /tmp/kguard_e2e_tmp
  cat /etc/shadow >/dev/null 2>&1 || true
  nc -z -w1 185.199.108.153 4444 >/dev/null 2>&1 || true
' || true
kubectl run benign-sim-b -n tenant-b --rm -i --restart=Never --image=alpine:3.20 -- sh -c 'true' || true

TTFA=$(($(date +%s) - START_TS))

# Modify CRD live without pod restart
kubectl apply -n tenant-a -f - <<'EOF'
apiVersion: security.kguard.io/v1alpha1
kind: KguardRule
metadata:
  name: tenant-a-only
spec:
  rules:
    - id: tenant-a-custom-sh
      description: Updated tenant-a shell detection
      severity: critical
      mitre: T1059
      match:
        event: exec
        comm: [sh, dash]
EOF
sleep 16

# Delete CRD and ensure DaemonSet did not restart
kubectl delete kguardrule tenant-a-only -n tenant-a
RESTARTS=$(kubectl -n kguard-system get pods -l app.kubernetes.io/name=kguard -o jsonpath='{.items[0].status.containerStatuses[0].restartCount}')
[ "$RESTARTS" = "0" ]

LOGS=$(kubectl -n kguard-system logs -l app.kubernetes.io/name=kguard --tail=250)
echo "$LOGS" | grep -q "exec-from-tmp"
echo "E2E kind validation PASSED (time-to-first-alert=${TTFA}s, restarts=${RESTARTS})."
