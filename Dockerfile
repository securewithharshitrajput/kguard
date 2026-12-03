# syntax=docker/dockerfile:1
# Multi-arch kguard build (linux/amd64, linux/arm64).
# Requires no host compiler at runtime: CO-RE eBPF bytecode is embedded in the static Go binary.
FROM --platform=$BUILDPLATFORM golang:1.23-bookworm AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64

RUN apt-get update && apt-get install -y --no-install-recommends \
    clang llvm libbpf-dev libelf-dev make git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
# If running on a host with /sys/kernel/btf/vmlinux available during build, regenerate;
# otherwise use committed CO-RE bindings for cross-arch builds.
RUN if [ -f /sys/kernel/btf/vmlinux ] && [ "$(uname -m)" = "x86_64" ] && [ "$TARGETARCH" = "amd64" ]; then \
      make vmlinux || true; \
    fi
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -ldflags="-s -w -X main.version=${VERSION:-0.2.0}" \
    -o /out/kguard ./cmd/kguard

FROM gcr.io/distroless/static-debian12:latest
COPY --from=builder /out/kguard /usr/local/bin/kguard
COPY rules/ /etc/kguard/rules/
ENTRYPOINT ["/usr/local/bin/kguard"]
CMD ["run", "--rules", "/etc/kguard/rules/default.yaml", "--alerts-only"]
