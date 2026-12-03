# MITRE ATT&CK Container Matrix Coverage Map

## Existing Coverage (`rules/default.yaml` before Priority 3)

| Technique ID | Technique Name | Covered by Rule | Hook Used |
|---|---|---|---|
| `T1505.003` | Server Software Component: Web Shell | `webserver-spawns-shell` | `sched_process_exec` |
| `T1059` | Command and Scripting Interpreter | `exec-from-tmp`, `tmp-exec-then-external-connect` | `sched_process_exec`, `tcp_connect` |
| `T1059.004` | Unix Shell | `shell-makes-network-connection` | `tcp_connect` |
| `T1105` | Ingress Tool Transfer | `download-piped-to-shell` | `sched_process_exec` |
| `T1003.008` | OS Credential Dumping: `/etc/passwd` & `/etc/shadow` | `read-etc-shadow`, `credential-dump-exfil-chain` | `openat`, provenance graph |
| `T1098.004` | Account Manipulation: SSH Authorized Keys | `modify-authorized-keys` | `openat` |
| `T1053` | Scheduled Task/Job | `modify-persistence` | `openat` |
| `T1496` | Resource Hijacking | `connect-to-mining-pool-port` | `tcp_connect` |
| `T1046` | Network Service Discovery | `suspicious-discovery-tooling`, `outbound-port-scan` | `sched_process_exec`, `tcp_connect` |
| `T1620` | Reflective Code Loading | `exec-deleted-or-memfd` | `sched_process_exec` |
| `T1611` | Escape to Host | `mount-host-escape` | `sys_enter_mount` |
| `T1055.008` | Process Injection: Ptrace | `ptrace-credential-theft` | `sys_enter_ptrace`, `process_vm_readv` |
| `T1548` | Abuse Elevation Control Mechanism | `priv-escalation-setuid-root` | `setuid`, `setgid`, `capset` |
| `T1562.001` | Impair Defenses: Disable or Modify Tools | `bpf-syscall-activity`, `selfprotect-bpf-tamper` | `sys_enter_bpf` |

## Top 5 Container Matrix Gaps Closed (Existing Hooks Only)

| Technique ID | Technique Name | New Rule Added | Justification & Hook |
|---|---|---|---|
| `T1610` | Deploy Container | `deploy-container-from-workload` | Detects containerized workloads invoking `docker`/`podman`/`ctr`/`crictl`/`kubectl` `run`/`create`/`exec` (`sched_process_exec`). |
| `T1543.002` | Create or Modify System Process: Systemd Service | `exec-systemd-service-manipulation` | Detects `systemctl enable/start/daemon-reload` inside containers (`sched_process_exec`). |
| `T1574.006` | Hijack Execution Flow: Dynamic Linker Hijacking | `ld-preload-hijack` | Detects opening `/etc/ld.so.preload` or `/etc/ld.so.conf` for shared-library hijacking (`openat`). |
| `T1552.007` | Unsecured Credentials: Container API | `read-k8s-serviceaccount-token` | Detects non-control-plane processes reading `/var/run/secrets/kubernetes.io/serviceaccount/token` (`openat`). |
| `T1105` | Ingress Tool Transfer (staged to `/tmp`) | `wget-curl-drop-to-tmp` | Stateful 20s sequence: `curl`/`wget` exec followed by opening `/tmp/`, `/dev/shm/`, or `/var/tmp/` without requiring `|sh` args (`sched_process_exec` + `openat`). |

*Skipped gap:* `T1070.004` (Indicator Removal: File Deletion) requires `unlinkat`, which is not currently hooked in `bpf/kguard.bpf.c`.
