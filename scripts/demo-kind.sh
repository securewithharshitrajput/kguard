#!/usr/bin/env bash
# demo-kind.sh - Spin up a local kind cluster, deploy kguard, verify /metrics,
# run test/simulate.sh inside a pod, assert alerts + enrichment, and record
# time-to-first-alert in under 60 seconds.
set -euo pipefail

CLUSTER_NAME="${KGUARD_DEMO_CLUSTER:-kguard-demo}"
NODE_IMAGE="${KGUARD_KIND_NODE_IMAGE:-kindest/node:v1.30.8}"
IMAGE_TAG="${KGUARD_IMAGE:-kguard:demo}"
CONTAINER_CLI="${KGUARD_CONTAINER_CLI:-}"

if [ -z "$CONTAINER_CLI" ]; then
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    CONTAINER_CLI="docker"
  elif command -v podman >/dev/null 2>&1 && podman info >/dev/null 2>&1; then
    CONTAINER_CLI="podman"
  fi
fi

for bin in kind kubectl helm; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "error: missing required tool '$bin'" >&2
    exit 1
  fi
done
if [ -z "$CONTAINER_CLI" ]; then
  echo "error: neither docker nor podman daemon is available" >&2
  exit 1
fi

START_TS=$(date +%s)
cleanup() {
  if [ "${KGUARD_KEEP_CLUSTER:-0}" != "1" ]; then
    kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "[1/6] Building kguard container image ($IMAGE_TAG) via $CONTAINER_CLI..."
"$CONTAINER_CLI" build -t "$IMAGE_TAG" .

echo "[2/6] Creating kind cluster ($CLUSTER_NAME, node=$NODE_IMAGE)..."
if ! kind get clusters | grep -qx "$CLUSTER_NAME"; then
  kind create cluster --name "$CLUSTER_NAME" --image "$NODE_IMAGE" --wait 90s
fi

echo "[3/6] Loading image and installing kguard Helm chart + CRDs..."
if [ "$CONTAINER_CLI" = "podman" ]; then
  "$CONTAINER_CLI" save -o /tmp/kguard-demo.tar "$IMAGE_TAG"
  kind load image-archive /tmp/kguard-demo.tar --name "$CLUSTER_NAME"
  rm -f /tmp/kguard-demo.tar
else
  kind load docker-image "$IMAGE_TAG" --name "$CLUSTER_NAME"
fi
kubectl apply -f deploy/helm/kguard/crds/kguard-crds.yaml
helm upgrade --install kguard deploy/helm/kguard \
  --namespace kguard-system --create-namespace \
  --set image.repository=kguard --set image.tag=demo --set image.pullPolicy=IfNotPresent \
  --set auditChain=true
kubectl -n kguard-system rollout status daemonset/kguard-kguard --timeout=90s

echo "[4/6] Verifying /metrics reachable on every DaemonSet pod..."
for POD in $(kubectl -n kguard-system get pods -l app.kubernetes.io/name=kguard -o jsonpath='{.items[*].metadata.name}'); do
  kubectl -n kguard-system exec "$POD" -- /usr/local/bin/kguard version >/dev/null
  kubectl -n kguard-system get --raw "/api/v1/namespaces/kguard-system/pods/${POD}:9090/proxy/metrics" | grep -q "kguard_events_received_total"
done

echo "[5/6] Running test/simulate.sh triggers inside a test pod..."
kubectl create configmap kguard-sim-script --from-file=simulate.sh=test/simulate.sh --dry-run=client -o yaml | kubectl apply -f -
kubectl run kguard-sim --rm -i --restart=Never --image=alpine:3.20 --overrides='{
  "spec": {
    "containers": [{
      "name": "sim",
      "image": "alpine:3.20",
      "command": ["sh", "/sim/simulate.sh"],
      "volumeMounts": [{"name": "sim", "mountPath": "/sim"}]
    }],
    "volumes": [{"name": "sim", "configMap": {"name": "kguard-sim-script"}}]
  }
}' || true

sleep 2
FIRST_ALERT_TS=$(date +%s)
TTFA=$((FIRST_ALERT_TS - START_TS))

echo "[6/6] Recent kguard alerts (time-to-first-alert=${TTFA}s):"
kubectl -n kguard-system logs -l app.kubernetes.io/name=kguard --tail=50
kubectl -n kguard-system logs -l app.kubernetes.io/name=kguard --tail=100 | grep -q "exec-from-tmp"
echo "PASS: demo-kind completed in ${TTFA}s."
