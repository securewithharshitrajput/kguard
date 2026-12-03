# kguard build file.
#
# Targets:
#   make vmlinux   generate bpf/vmlinux.h from the running kernel's BTF
#   make generate  run bpf2go to compile the eBPF C and emit Go bindings
#   make build     build the kguard binary into ./bin/kguard
#   make test      run unit tests and replay test suite
#   make validate  validate all shipped YAML rulesets
#   make bench     run pipeline & memory-bound benchmarks
#   make demo      spin up a 60s kind cluster demo
#   make clean     remove generated and built artifacts

BPFTOOL ?= bpftool
CLANG   ?= clang
GO      ?= go

VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -ldflags "-X main.version=$(VERSION)"

BIN := bin/kguard

.PHONY: all
all: build

bpf/vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

.PHONY: vmlinux
vmlinux: bpf/vmlinux.h

.PHONY: generate
generate: bpf/vmlinux.h
	$(GO) generate ./...

.PHONY: build
build: generate
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build $(LDFLAGS) -o $(BIN) ./cmd/kguard
	@echo "built $(BIN) ($(VERSION))"

.PHONY: validate
validate: build
	$(BIN) rules validate -rules rules/default.yaml,rules/compliance-cis.yaml

.PHONY: test
test: build
	$(GO) test -race ./...
	$(BIN) rules validate -rules rules/default.yaml,rules/compliance-cis.yaml
	$(BIN) rules test -rules rules/default.yaml --replay testdata/attack_replay.jsonl --expect testdata/attack_expect.yaml
	$(BIN) rules test -rules rules/default.yaml --replay testdata/benign_replay.jsonl --expect testdata/benign_expect.yaml

.PHONY: bench
bench:
	$(GO) test -v ./test/... -run TestHighLoad50kEventsMemoryBounded
	$(GO) test -bench=. -benchmem ./test/...

.PHONY: demo
demo:
	./scripts/demo-kind.sh

.PHONY: e2e-kind
e2e-kind:
	./scripts/e2e-kind.sh

.PHONY: rules
rules: validate

.PHONY: run
run: build
	sudo $(BIN) run -rules rules/default.yaml

.PHONY: tidy
tidy:
	$(GO) mod tidy

.PHONY: vet
vet:
	$(GO) vet ./...

.PHONY: clean
clean:
	rm -rf bin
	rm -f internal/loader/kguard_bpf*.go internal/loader/kguard_bpf*.o
	rm -f bpf/vmlinux.h
