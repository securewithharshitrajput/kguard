# Running kguard on Hardened & Immutable Linux Distributions

kguard embeds CO-RE eBPF bytecode inside a single static Go binary (`CGO_ENABLED=0`) and requires **no host `clang`, `llvm`, kernel headers, or `debugfs` mount** at runtime. This makes it compatible out of the box with immutable and hardened Kubernetes OSes.

## Shared Kernel Requirements
- Linux kernel **5.8+** with `CONFIG_DEBUG_INFO_BTF=y` (`/sys/kernel/btf/vmlinux` present)
- `tracefs` mounted at `/sys/kernel/tracing` (default on systemd and immutable OSes)
- `bpffs` mounted at `/sys/fs/bpf` (for `--pin-maps`)

## Talos Linux
Talos has no package manager, no SSH, and a read-only root filesystem. Deploy with the `talos` preset:

```bash
helm install kguard deploy/helm/kguard \
  --namespace kguard-system --create-namespace \
  --set hardenedDistro=talos \
  --set leastPrivilege=true
```

Note: Talos mounts BTF at `/sys/kernel/btf/vmlinux` and tracefs at `/sys/kernel/tracing`. Ensure the `kguard-system` namespace uses the `privileged` Pod Security Standard label (`pod-security.kubernetes.io/enforce=privileged`) if `hostPID: true` and `CAP_BPF`/`CAP_PERFMON` are used.

## AWS Bottlerocket
Bottlerocket enforces SELinux and read-only `/` with `tracefs` at `/sys/kernel/tracing`:

```bash
helm install kguard deploy/helm/kguard \
  --namespace kguard-system --create-namespace \
  --set hardenedDistro=bottlerocket \
  --set leastPrivilege=true
```

## Flatcar Container Linux
Flatcar exposes `/sys/kernel/btf/vmlinux` and `/sys/kernel/tracing` cleanly:

```bash
helm install kguard deploy/helm/kguard \
  --namespace kguard-system --create-namespace \
  --set hardenedDistro=flatcar
```
