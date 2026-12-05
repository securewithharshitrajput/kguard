# Independent Real-Kernel Validation Evidence — AWS EC2 Round 5 (2026-12-05)

> **Environment:** AWS EC2 `t3.micro` (`i-0cbf5c7e112b87e6d`, `us-east-1c`), `909 MiB` RAM + `1024 MiB` `/swapfile` (instance terminated and temporary SG/key deleted after verification).
> **Distro & Kernel:** Ubuntu 24.04.5 LTS (`ami-0f3cf53976cd62294`), Linux `7.0.0-1021-aws` (`x86_64`), `/sys/kernel/btf/vmlinux` (`7,177,811` bytes).
> **Policy loaded:** `rules/default.yaml` (39 rules), flags `--rules rules/default.yaml --metrics-addr :9090 --log <path> --audit-chain --pin-maps /sys/fs/bpf/kguard --alerts-only`.

---

## 1. Phase 1 — Live Kernel Build, Verifier & Attachment (`7.0.0-1021-aws`)

- `make vmlinux && make build`: **PASS** (`2512`-byte `struct event` with `MAX_ARGS_LEN = 2048` accepted by the Linux `7.0.0-1021-aws` BPF verifier).
- Startup output (`/tmp/r5.out`):
  - `kguard dev - loaded 39 rules from rules/default.yaml`
  - `metrics & console listening on :9090`
  - `ALL_HOOKS_READY`
- `sudo bpftool prog show | grep -c 'handle_'`: **`24`** programs attached (`IDs 83..106`, all `handle_*` probes loaded with 0 verifier rejections).
- `sudo bpftool map show`: **`8`** maps loaded (`initialized_map`, `config_map`, `events`, `stats_map`, `zero_event_map`, `fsconfig_scratc`, `scratch`, `file_prefix_map`).
- Startup failure counters: `kguard_ringbuf_reserve_failures_total = 0`, `kguard_string_read_failures_total = 0`.

---

## 2. Phase 2 — Test A: Intermittent Loss & Initialization Race (`2000/2000`)

Ran 1,000 sequential `cat /etc/shadow` calls (baseline) followed immediately by 1,000 sequential `cat /etc/shadow` calls under concurrent `stress-ng --cpu 2 --timeout 120s`:

| Run Phase | `exec` (`cat /etc/shadow`) | `read-etc-shadow` Alerts | Reserve Failures | String Read Failures | Status |
| --- | --- | --- | --- | --- | --- |
| Baseline (1,000×) | `1,000` (total `exec=1,103`) | `1,000` | `0` | `0` | **PASS** |
| CPU Stress (`stress-ng --cpu 2`, +1,000×) | `+1,000` (total `exec=2,202`) | `+1,000` (`2,000` cumulative) | `0` | `0` | **PASS** |

- Exact `jq` verification across hash-chained `/tmp/r5.jsonl`:
  - `exec_cat_shadow=2000` (`Kind=="exec" and Comm=="cat" and Args index("/etc/shadow")`)
  - `alert_read_shadow=2000` (`rule=="read-etc-shadow" and Kind=="file" and Comm=="cat" and Filename=="/etc/shadow"`)

---

## 3. Phase 3 — Tests B–F: Real Kernel Syscall & Evasion PoCs

| Test | Scenario / Command | Observed Telemetry & Alerts | Status |
| --- | --- | --- | --- |
| **B (`io_uring`)** | C/`liburing` binary `/tmp/iou` calling `IORING_OP_OPENAT` (`/etc/shadow` -> `fd=4`) + `IORING_OP_READ` (`63` bytes) | Emitted 1 `Kind="io_uring"` `setup` + 2 `enter` (`ToSubmit=1`); fired **`2` `io-uring-activity`** (`high`, `T1059`); `iou_file_shadow=0` (`do_sys_openat2` does not see SQE opens) | **PARTIAL** (Ring submission caught; SQE file target invisible) |
| **C (`fsconfig`)** | C binary `/tmp/fsconfig`: 1× 4200-byte `FSCONFIG_SET_STRING` (`EINVAL` on `7.0.0-1021-aws`) + 20× short `FSCONFIG_SET_STRING` calls | Captured `21` `Kind="fsconfig"` events (`KeyLen=511, ValueLen=4097` captured in `fsconfig_scratch`); 20× burst fired **`container-escape-fsconfig`** (`critical`, `T1068`) | **PARTIAL / BLOCKED** (Pattern detected; real CVE-2022-0185 exploit requires unpatched `<5.16.2` kernel) |
| **D (`chdir`)** | Host `bash -c "cd /proc/self/fd/3"` vs. Docker `busybox` `cd /proc/self/fd/3` (CVE-2024-21626 Leaky Vessels) | Host logged `Kind="chdir"` (`Filename="/proc/self/fd/3"`, `InContainer=false`, `0` alerts); Docker logged `InContainer=true` (`ContainerID="9e40c29c3e88"`) and fired **`container-cwd-escape`** (`critical`, `T1611`) | **PASS** |
| **E (`module_load`)** | `sudo insmod /lib/modules/7.0.0-1021-aws/kernel/drivers/block/nbd.ko.zst` | Captured `Kind="module_load"` (`Op="finit_module"`, `Filename="nbd.ko.zst"`) and fired **`kernel-module-load`** (`critical`, `T1547.006`); routine `modprobe veth.ko.zst` / `nf_conntrack_netlink.ko.zst` logged telemetry with `0` FP | **PASS** |
| **F (`namespace`)** | Host `sudo unshare --mount --pid --net --fork /bin/true` vs. Docker `busybox` `unshare -m -p -n -f /bin/true` | Host logged `Kind="namespace"` (`Op="unshare"`, `Flags=0x60020000`, `0` alerts); Docker logged `InContainer=true` (`ContainerID="f7da5cd6a821"`) and fired **`namespace-escape-attempt`** (`high`, `T1611`) | **PASS** |

---

## 4. Phase 4a — Test G: Live MITRE CALDERA `5.0.0` + Sandcat Evaluation

Installed MITRE CALDERA `5.0.0` (`sandcat` + `stockpile`) locally on `3.94.166.74` (`batch` planner `788107d5-dc1e-4204-9269-38df0186d3e7`), started `kguard` (`ALL_HOOKS_READY`, `--audit-chain` to `~/r5-logs/r5-caldera.jsonl`), and ran two live operations against Sandcat agents (`msaqvu`, `lrtjwn`):

1. **`kguard-r5-discovery` (`0f4c3c67-845e-49a0-927e-90ed33c044e0`)**
2. **`kguard-r5-privesc` (`kguard-linux-privesc-eval` custom Linux PrivEsc / Credential Access / Discovery profile)**

| Technique ID | Ability / Action | kguard Alert Fired? | Event Kind | Notes |
| --- | --- | --- | --- | --- |
| `T1070.003` | Sandcat bootstrap (`> $HOME/.bash_history && unset HISTFILE`) | **YES** (`bash-history-tamper-or-dump`, `high`, ×2) | `exec` | Caught both `msaqvu` & `lrtjwn` |
| `T1033` | Identify active user (`whoami`) | Telemetry only (`exec`, no alert) | `exec` | Benign recon command; captured in full `Args` |
| `T1069.001` | Permission Groups Discovery (`groups`) | Telemetry only (`exec`, no alert) | `exec` | Benign recon command; captured in full `Args` |
| `T1087.001` | Find local users (`cut -d: -f1 /etc/passwd`) | Telemetry only (`exec`, no alert) | `exec` | Captured in `exec` telemetry; no standalone alert rule |
| `T1057` | Find user processes (`ps aux \| grep ...` ×4) | Telemetry only (`exec`, no alert) | `exec` | Captured all 4 runs in `exec` telemetry |
| `T1574.010` | Weak executable files (`find / ... -perm -333`) | **YES** (`suid-binary-enumeration`, `medium`, ×1) | `exec` | Fired immediately on `sh -c find ... -perm -333` |
| `T1082` | `LinEnum.sh` script (`wget`, `/tmp/exfil.txt`, `/etc/shadow`, `/etc/cron*`, `ip`) | **YES** (`interpreter-exec-from-tmp`, `read-etc-shadow`, `modify-persistence` ×17, `priv-escalation-setuid-root` ×3) | `exec`, `file`, `priv` | Multi-stage PrivEsc chain caught across 4 rules |
| `T1049` | Find System Network Connections (`netstat -anto`) | Telemetry only (`exec`, no alert) | `exec` | Captured in `exec` telemetry (`status=1`, `net-tools` absent) |
| `T1018` | Parse SSH known_hosts (`cat ~/.ssh/known_hosts`) | Telemetry only (`exec`, no alert) | `exec` | Captured in `exec` telemetry |
| `T1005` | Parse SSH config (`pip install -q stormssh`) | **YES** (`interpreter-exec-from-tmp` ×4, `mass-file-deletion` ×1) | `exec`, `unlink` | Fired on `/tmp/pip-build-env-*` & pip wheel cleanup |
| `T1552.004` | Find private keys (`find /etc ... *.key / *.pem`) | **YES** (`private-key-discovery`, `medium`, ×3) | `exec` | Matched `sh` loop + child `find *.key`, `find *.pem` |
| `T1552.003` | Dump history (`cat ~/.bash_history`) | **YES** (`bash-history-tamper-or-dump`, `high`, ×2) | `exec` | Matched `sh -c cat ~/.bash_history` + child `cat` |

- Metrics at completion of CALDERA operations: `kguard_ringbuf_reserve_failures_total = 0`, `kguard_string_read_failures_total = 0`.
- Hash-chain audit verification: `OK: verified 6654 hash-chained audit record(s) in /home/ubuntu/r5-logs/r5-caldera.jsonl`.

---

## 5. Phase 4b — Test H: 1-Hour False-Positive Rate Under Load Spikes

- **Runtime:** `01:02:01` continuous `kguard` PID `4763` (`ALL_HOOKS_READY`, `15:54:25Z` -> `16:49:28Z` active cycles, audited at `16:56Z`).
- **Workload (10 cycles):**
  - `stress-ng --cpu 2 --vm 1 --vm-bytes 400M --timeout 60s` ×10
  - `for i in $(seq 1 50); do /bin/true & done` ×20 bursts (1,000 short-lived processes)
  - `sudo apt-get update -qq` ×10
  - `sudo logrotate -f /etc/logrotate.conf` ×10
  - `sudo systemctl restart cron rsyslog` ×10
- **Results:**
  - Events received: **`11,402`** (`exit=4,241`, `exec=3,433`, `file=2,328`, `mount=361`, `priv=351`, `unlink=340`, `chdir=167`, `umount=92`, `namespace=44`, `connect=40`, `bpf=2`, `fsconfig=2`, `accept=1`)
  - Rules evaluated: `444,639`
  - **Alerts fired / False positives: `0` (`FPR = 0%`)**
  - Loss counters: `kguard_ringbuf_reserve_failures_total = 0`, `kguard_string_read_failures_total = 0`
  - Resource footprint: `11.30s` agent CPU (`0.30%` avg CPU), `29,934,104` bytes (`28.5 MiB`) Go memory gauge / `54,752 KiB` (`53.5 MiB`) RSS
  - Audit chain check: `OK: verified 11753 hash-chained audit record(s) in /home/ubuntu/r5-logs/r5-fpr.jsonl`

---

## 6. Clean Termination Proof

- Terminated `i-0cbf5c7e112b87e6d`, deleted security group `sg-04df3666d72f78814` and temporary key pair `key-00aa241679091837e`.
- Verified `aws ec2 describe-instances --region us-east-1 --filters "Name=tag:Project,Values=kguard-validation" --query "Reservations[].Instances[].[InstanceId,State.Name]" --output text` -> `i-0cbf5c7e112b87e6d terminated`.
