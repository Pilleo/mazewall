SHELL := /bin/bash
GO_RUN := ./scripts/go-run.sh
DOCKER ?= docker
DOCKER_HOST_ARG ?= --host unix:///var/run/docker.sock
LLVM_BUILDER_IMAGE ?= ghcr.io/inspektor-gadget/gadget-builder@sha256:dba339d2a2f189ae5fcdc08730e6cac128d4ed30c3af42e5fb93a5c8cf4c77aa
CLANG ?= clang
BPFTOOL ?= $(shell command -v bpftool 2>/dev/null || echo /usr/sbin/bpftool)
VMLINUX_H ?= $(CURDIR)/build/vmlinux.h
BPF_OBJ := internal/otelwire/jvm_enricher_bpfel.o
OUTPUT ?= build/mw-jvm-enricher

OVERLAY_TEST_PACKAGES := \
	go.opentelemetry.io/ebpf-profiler/libpf \
	go.opentelemetry.io/ebpf-profiler/interpreter/hotspot

.PHONY: deps bpf overlay-unit unit vuln build clean

deps:
	@$(GO_RUN) run ./cmd/prepare-otel prepare --skip-patch
	@set -e; PROF_DIR="$$($(GO_RUN) run ./cmd/prepare-otel profiler-dir)"; \
	if [ ! -f "$$PROF_DIR/.mw-patched" ]; then \
		for p in $$($(GO_RUN) run ./cmd/prepare-otel list-patches); do \
			patch -d "$$PROF_DIR" --batch --forward --fuzz=0 -p1 -i "$(CURDIR)/$$p"; \
		done; \
		touch "$$PROF_DIR/.mw-patched"; \
	fi; \
	if [ ! -f "$$PROF_DIR/.mw-ebpf-stamp.json" ] || ! $(GO_RUN) run ./cmd/prepare-otel verify-ebpf >/dev/null 2>&1; then \
		$(DOCKER) $(DOCKER_HOST_ARG) run --rm --network=none --user "$$(id -u):$$(id -g)" \
			-v "$(CURDIR)/$$PROF_DIR:/provider:rw" -w /provider/support/ebpf \
			$(LLVM_BUILDER_IMAGE) bash -c 'chmod +x print_instruction_count.sh && export PATH=/usr/lib/llvm-18/bin:$$PATH && find . -maxdepth 1 \( -name "*.o" -o -name "*.d" \) -delete && make -s -o errors.h TARGET_ARCH=amd64 BPF_CLANG=clang BPF_LINK=llvm-link-18 LLC=llc-18 STRIP=llvm-strip'; \
		$(GO_RUN) run ./cmd/prepare-otel stamp-ebpf; \
	fi
	@$(GO_RUN) run ./cmd/prepare-otel verify-ebpf

$(VMLINUX_H):
	@mkdir -p build
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > "$@"

bpf: $(VMLINUX_H) bpf/jvm_enricher.bpf.c
	$(CLANG) -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_x86 \
		-isystem build -I/usr/include -c bpf/jvm_enricher.bpf.c -o $(BPF_OBJ)

overlay-unit: deps
	$(GO_RUN) test -race -modfile build/enricher.go.mod $(OVERLAY_TEST_PACKAGES)

unit: deps bpf overlay-unit
	$(GO_RUN) test -race -modfile build/enricher.go.mod io.mazewall/enricher-core/... ./...

vuln: deps bpf
	@if ! $(GO_RUN) --exec sh -c 'command -v govulncheck >/dev/null 2>&1'; then \
		$(GO_RUN) install golang.org/x/vuln/cmd/govulncheck@v1.11.0; \
	fi
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS="-modfile=build/enricher.go.mod -mod=readonly -trimpath -buildvcs=false" $(GO_RUN) --exec govulncheck io.mazewall/enricher-core/... ./...

build: deps bpf
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO_RUN) build \
		-modfile build/enricher.go.mod -trimpath -buildvcs=false \
		-ldflags "-s -w" -o "$(OUTPUT)" ./cmd/mw-jvm-enricher
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO_RUN) build \
		-modfile build/enricher.go.mod -trimpath -buildvcs=false \
		-ldflags "-s -w" -o "build/mw-kubescape-merge" ./cmd/mw-kubescape-merge
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO_RUN) build \
		-modfile build/enricher.go.mod -trimpath -buildvcs=false \
		-ldflags "-s -w" -o "build/mw-pin-jvm" ./cmd/mw-pin-jvm

clean:
	chmod -R u+w build 2>/dev/null || true
	rm -rf build $(BPF_OBJ)
