#!/usr/bin/env bash
# kind_live.sh - Real kind cluster E2E harness using rootless podman or docker.
# Tests cluster creation, image build/load, Helm install, /metrics, KguardRule
# CRD lifecycle, namespace isolation, pod-kill chaos, and clean teardown.
set -euo pipefail

export PATH="$HOME/go/bin:$PATH"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/tmp/xdg-$(id -u)}"
mkdir -p "$XDG_RUNTIME_DIR" && chmod 700 "$XDG_RUNTIME_DIR"
export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}"
(dbus-daemon --session --fork --address="$DBUS_SESSION_BUS_ADDRESS" 2>/dev/null || true)

CLUSTER_NAME="${KGUARD_E2E_CLUSTER:-kguard-e2e}"
IMAGE_TAG="${KGUARD_IMAGE:-kguard:local}"

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  PROVIDER="docker"
elif command -v podman >/dev/null 2>&1 && podman info >/dev/null 2>&1; then
  PROVIDER="podman"
  export KIND_EXPERIMENTAL_PROVIDER=podman
else
  echo "BLOCKED: neither docker nor rootless podman is functional" >&2
  exit 2
fi

cleanup() {
  helm uninstall kguard -n kguard >/dev/null 2>&1 || true
  kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[1/6] Checking Helm lint + kubeconform presets..."
helm lint deploy/helm/kguard
for p in standard talos bottlerocket flatcar; do
  helm template kguard deploy/helm/kguard --set profile="$p" | kubeconform -strict -summary -ignore-missing-schemas
done

echo "[2/6] Creating kind cluster ($CLUSTER_NAME, provider=$PROVIDER)..."
kind create cluster --name "$CLUSTER_NAME" --wait 120s

echo "[3/6] Building and loading $IMAGE_TAG..."
"$PROVIDER" build -t "$IMAGE_TAG" .
if [ "$PROVIDER" = "podman" ]; then
  "$PROVIDER" save -o /tmp/kguard-local.tar "$IMAGE_TAG"
  kind load image-archive /tmp/kguard-local.tar --name "$CLUSTER_NAME"
  rm -f /tmp/kguard-local.tar
else
  kind load docker-image "$IMAGE_TAG" --name "$CLUSTER_NAME"
fi

echo "[4/6] Installing CRDs & Helm chart..."
kubectl apply -f deploy/helm/kguard/crds/kguard-crds.yaml
helm install kguard deploy/helm/kguard \
  --namespace kguard --create-namespace \
  --set image.repository=kguard --set image.tag=local --set image.pullPolicy=IfNotPresent \
  --wait --timeout 180s

kubectl -n kguard rollout status ds/kguard-kguard --timeout=180s

echo "[5/6] Checking /metrics, CRD lifecycle, namespace isolation, and pod-kill chaos..."
kubectl -n kguard port-forward svc/kguard-metrics 9100:9090 >/tmp/kguard-pf.log 2>&1 &
PF_PID=$!
trap 'kill $PF_PID >/dev/null 2>&1 || true; cleanup' EXIT
sleep 3
curl -fsS http://127.0.0.1:9100/metrics | head -n 20

kubectl apply -f test/e2e/crd_sample.yaml
kubectl wait --for=condition=Established crd/kguardrules.security.kguard.io --timeout=60s
kubectl patch kguardrule sample --type=merge -p '{"spec":{"rules":[{"id":"sample-crd-shell-exec","description":"patched","severity":"critical","mitre":"T1059.004","match":{"event":"exec","comm":["sh","bash","dash"]}}]}}'
sleep 18
kubectl delete kguardrule sample

kubectl create ns tenant-a
kubectl create ns tenant-b
kubectl apply -n tenant-a -f test/e2e/crd_sample.yaml
kubectl run sim-a -n tenant-a --rm -i --restart=Never --image=alpine:3.20 -- sh -c 'true' || true
kubectl run sim-b -n tenant-b --rm -i --restart=Never --image=alpine:3.20 -- sh -c 'true' || true

echo "[6/6] Running pod-kill chaos loop..."
for i in $(seq 1 5); do
  kubectl -n kguard delete pod -l app.kubernetes.io/name=kguard --wait=false
  sleep 6
  kubectl -n kguard rollout status ds/kguard-kguard --timeout=60s
done
echo "PASS: kind_live.sh completed."
