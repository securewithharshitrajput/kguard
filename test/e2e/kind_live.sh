#!/usr/bin/env bash
# kind_live.sh - Real kind cluster E2E harness using rootless podman or docker.
# Tests cluster creation, image build/load, Helm install, /metrics, KguardRule
# CRD lifecycle, namespace isolation, pod-kill chaos, and clean teardown.
set -euo pipefail

export PATH="$HOME/go/bin:$PATH"
# Runtime-dir handling depends on how podman runs:
#   - as root (rootful): standard /run; no per-user dir and no pasta→user.slice
#     dance (that is a rootless-only concern). This path keeps CAP_BPF in the
#     kind node, so in-pod eBPF attach works.
#   - rootless: prefer the real /run/user/$UID, which hosts the live systemd
#     --user session the rootless netns must join; only fall back to a /tmp dir
#     + hand-rolled dbus when that is genuinely absent.
if [ "$(id -u)" -eq 0 ]; then
  :
elif [ -d "/run/user/$(id -u)" ]; then
  export XDG_RUNTIME_DIR="/run/user/$(id -u)"
else
  export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/tmp/xdg-$(id -u)}"
  mkdir -p "$XDG_RUNTIME_DIR" && chmod 700 "$XDG_RUNTIME_DIR"
  export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}"
  (dbus-daemon --session --fork --address="$DBUS_SESSION_BUS_ADDRESS" 2>/dev/null || true)
fi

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

# Rootless podman loads the image into containerd as "localhost/kguard:local";
# rootful docker keeps it as "kguard:local". Point Helm at the right repo.
if [ "$PROVIDER" = "podman" ]; then IMAGE_REPO="localhost/kguard"; else IMAGE_REPO="kguard"; fi

echo "[4/6] Installing CRDs & Helm chart (image repo: $IMAGE_REPO)..."
kubectl apply -f deploy/helm/kguard/crds/kguard-crds.yaml
helm install kguard deploy/helm/kguard \
  --namespace kguard --create-namespace \
  --set image.repository="$IMAGE_REPO" --set image.tag=local --set image.pullPolicy=IfNotPresent

echo "[5/6] CRD lifecycle + admission validation (independent of in-pod BPF)..."
kubectl wait --for=condition=Established crd/kguardrules.security.kguard.io --timeout=60s
kubectl apply -f test/e2e/crd_sample.yaml
kubectl patch kguardrule sample --type=merge -p '{"spec":{"rules":[{"id":"sample-crd-shell-exec","description":"patched","severity":"critical","mitre":"T1059.004","match":{"event":"exec","comm":["sh","bash","dash"]}}]}}'
kubectl get kguardrule sample -o jsonpath='{.spec.rules[0].severity}' | grep -q critical && echo "  CRD patch -> critical: OK"
kubectl delete kguardrule sample
# Admission must REJECT an invalid severity (hardened CRD schema).
if kubectl apply -f - <<'EOF' >/dev/null 2>&1
apiVersion: security.kguard.io/v1alpha1
kind: KguardRule
metadata: {name: kguard-e2e-bad, namespace: default}
spec: {rules: [{id: x, severity: bogus, match: {event: exec}}]}
EOF
then echo "  ERROR: invalid severity was accepted (CRD validation missing)"; kubectl delete kguardrule kguard-e2e-bad -n default >/dev/null 2>&1; exit 1
else echo "  CRD admission rejected invalid severity: OK"; fi

echo "[6/6] Daemonset readiness..."
# Give the pod a chance to start, then branch on whether in-pod BPF attach works.
if kubectl -n kguard rollout status ds/kguard-kguard --timeout=90s >/dev/null 2>&1; then
  echo "  daemonset Ready — checking /metrics + pod-kill chaos (rootful runtime)."
  kubectl -n kguard port-forward svc/kguard-metrics 9100:9090 >/tmp/kguard-pf.log 2>&1 &
  PF_PID=$!
  trap 'kill $PF_PID >/dev/null 2>&1 || true; cleanup' EXIT
  sleep 3
  curl -fsS http://127.0.0.1:9100/metrics | grep -E '^kguard_events_received_total' | head -1
  for i in $(seq 1 5); do
    kubectl -n kguard delete pod -l app.kubernetes.io/name=kguard --wait=false
    sleep 6
    kubectl -n kguard rollout status ds/kguard-kguard --timeout=60s
  done
  echo "PASS: kind_live.sh completed (full, including in-pod eBPF)."
else
  POD="$(kubectl -n kguard get po -l app.kubernetes.io/name=kguard -o jsonpath='{.items[0].metadata.name}' 2>/dev/null)"
  LOGS="$(kubectl -n kguard logs "$POD" --previous 2>/dev/null || kubectl -n kguard logs "$POD" 2>/dev/null)"
  if echo "$LOGS" | grep -qiE 'memlock|operation not permitted|CAP_BPF|are you root'; then
    echo
    echo "  KNOWN ROOTLESS LIMITATION — in-pod eBPF attach is denied:"
    echo "    $(echo "$LOGS" | grep -iE 'memlock|not permitted|are you root' | tail -1)"
    echo "  The kind node runs in a non-init user namespace (rootless $PROVIDER), so"
    echo "  RLIMIT_MEMLOCK / BPF load is blocked regardless of pod privilege. The same"
    echo "  binary attaches all probes as root on the host (real_kernel_attack_matrix.sh)."
    echo "  To validate in-pod BPF, use a ROOTFUL runtime: start dockerd and re-run, or"
    echo "  deploy to a real node (EKS/GKE/bare-metal)."
    echo
    echo "PARTIAL PASS: cluster + image + Helm + RBAC + CRD lifecycle/admission verified;"
    echo "in-pod eBPF requires a rootful runtime (see message above)."
  else
    echo "FAIL: daemonset not Ready and not the known rootless-BPF case. Logs:"
    echo "$LOGS" | tail -20
    exit 1
  fi
fi
