# kguard Next Validation Steps (Blocked Environment Gaps)

| Gap | Why blocked here | How to unblock |
|---|---|---|
| Real BPF load & host stress (`B1`, `B2`, `D1`, `D2`, `F1`) | Unprivileged shell (`CapEff=0`, `sudo -n` requires password) | `sudo KGUARD_RINGBUF_SIZE=65536 ./bin/kguard run --rules rules/default.yaml --metrics-addr :9090 --alerts-only` |
| Real K8s cluster E2E (`A1`, `A2`) | `kind`/`kubectl`/`helm`/`kubeconform` installed in `$HOME/go/bin`, `helm lint` + `kubeconform` pass, but rootless `podman` failed on `netavark` `/run/user/1000` & `org.freedesktop.systemd1` | `sudo systemctl start docker && KGUARD_E2E_KIND=1 ./test/e2e/kind_live.sh` |
| Real pod-kill chaos (`F4`) | Needs a running K8s cluster (`kind`/Docker) | `./test/chaos/pod_kill_loop.sh` |
| Real cgroup v2 `memory.max` test (`F3`) | `systemd-run --user` failed (`$DBUS_SESSION_BUS_ADDRESS` / delegated cgroup v2 unavailable) | `sudo systemd-run --scope -p MemoryMax=64M ./bin/kguard run --rules rules/default.yaml` |
| Side-by-side Falco/Tetragon benchmark (`7d`) | Neither `falco` nor `tetragon` is installed locally | `helm repo add falcosecurity https://falcosecurity.github.io/charts && helm install falco falcosecurity/falco` |
