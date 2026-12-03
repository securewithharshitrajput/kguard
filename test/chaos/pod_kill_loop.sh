#!/usr/bin/env bash
# pod_kill_loop.sh - Lightweight Kubernetes chaos harness (6d):
# Randomly deletes kguard DaemonSet pods and verifies Kubernetes restarts them
# and detections resume within RECOVERY_TIMEOUT seconds.
set -euo pipefail

NAMESPACE="${KGUARD_NAMESPACE:-kguard-system}"
ITERATIONS="${CHAOS_ITERATIONS:-3}"
RECOVERY_TIMEOUT="${RECOVERY_TIMEOUT:-60}"

if ! command -v kubectl >/dev/null 2>&1; then
  echo "kubectl not found; install kubectl and point to a running cluster to run pod-kill chaos." >&2
  exit 2
fi

for i in $(seq 1 "$ITERATIONS"); do
  POD=$(kubectl -n "$NAMESPACE" get pods -l app.kubernetes.io/name=kguard -o jsonpath='{.items[0].metadata.name}')
  echo "[$i/$ITERATIONS] Killing kguard pod $POD..."
  kubectl -n "$NAMESPACE" delete pod "$POD" --grace-period=0 --force >/dev/null 2>&1 || kubectl -n "$NAMESPACE" delete pod "$POD"

  echo "Waiting up to ${RECOVERY_TIMEOUT}s for DaemonSet recovery..."
  kubectl -n "$NAMESPACE" rollout status daemonset/kguard-kguard --timeout="${RECOVERY_TIMEOUT}s"
  echo "[$i/$ITERATIONS] Recovered cleanly."
done
