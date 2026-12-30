SHELL := /bin/bash
GO_RUN := ./scripts/go-run.sh
DOCKER ?= docker
DOCKER_HOST_ARG ?= --host unix:///var/run/docker.sock
GADGET_BUILDER_IMAGE ?= ghcr.io/inspektor-gadget/gadget-builder@sha256:dba339d2a2f189ae5fcdc08730e6cac128d4ed30c3af42e5fb93a5c8cf4c77aa
SOURCE_DATE_EPOCH ?= 1790985600
BUILDER_PULL ?= missing
OUTPUT ?= build/mw-ig-enricher
EMBED_TAR := internal/igrunner/embed/gadget.oci.tar
IG_HOME := $(CURDIR)/build/ig-home
OCI_STORE := $(CURDIR)/build/oci-store

OVERLAY_TEST_PACKAGES := \
	github.com/inspektor-gadget/inspektor-gadget/pkg/symbolizer/otel \
	go.opentelemetry.io/ebpf-profiler/libpf \
	go.opentelemetry.io/ebpf-profiler/interpreter/hotspot

.PHONY: deps gadget overlay-unit unit vuln build clean

deps:
	@$(GO_RUN) run ./cmd/prepare-ig prepare --skip-patch
	@set -e; \
	IG_DIR="$$($(GO_RUN) run ./cmd/prepare-ig ig-dir)"; \
	if [ ! -f "$$IG_DIR/.mw-patched" ]; then \
		for p in $$($(GO_RUN) run ./cmd/prepare-ig ig-patches); do \
			patch -d "$$IG_DIR" --batch --forward --fuzz=0 -p1 -i "$(CURDIR)/$$p"; \
		done; \
		touch "$$IG_DIR/.mw-patched"; \
	fi; \
	PROF_DIR="$$($(GO_RUN) run ./cmd/prepare-ig profiler-dir)"; \
	if [ ! -f "$$PROF_DIR/.mw-patched" ]; then \
		for p in $$($(GO_RUN) run ./cmd/prepare-ig profiler-patches); do \
			patch -d "$$PROF_DIR" --batch --forward --fuzz=0 -p1 -i "$(CURDIR)/$$p"; \
		done; \
		touch "$$PROF_DIR/.mw-patched"; \
	fi; \
	if [ ! -f "$$PROF_DIR/.mw-ebpf-stamp.json" ] || ! $(GO_RUN) run ./cmd/prepare-ig verify-ebpf >/dev/null 2>&1; then \
		$(DOCKER) $(DOCKER_HOST_ARG) run --rm --network=none --user "$$(id -u):$$(id -g)" \
			-v "$(CURDIR)/$$PROF_DIR:/provider:rw" -w /provider/support/ebpf \
			$(GADGET_BUILDER_IMAGE) bash -c 'chmod +x print_instruction_count.sh && export PATH=/usr/lib/llvm-18/bin:$$PATH && find . -maxdepth 1 \( -name "*.o" -o -name "*.d" \) -delete && make -s -o errors.h TARGET_ARCH=amd64 BPF_CLANG=clang BPF_LINK=llvm-link-18 LLC=llc-18 STRIP=llvm-strip'; \
		$(GO_RUN) run ./cmd/prepare-ig stamp-ebpf; \
	fi
	@$(GO_RUN) run ./cmd/prepare-ig verify-ebpf

gadget: deps
	@mkdir -p build/gadget internal/igrunner/embed "$(IG_HOME)"
	@set -e; if [ ! -s "$(EMBED_TAR)" ] || [ gadgets/mw-jvm-syscalls/program.bpf.c -nt "$(EMBED_TAR)" ] || [ gadgets/mw-jvm-syscalls/gadget.yaml -nt "$(EMBED_TAR)" ] || [ Makefile -nt "$(EMBED_TAR)" ] || [ cmd/prepare-ig/main.go -nt "$(EMBED_TAR)" ]; then \
		rm -f "$(EMBED_TAR)"; \
		CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOCACHE="$(CURDIR)/build/gadget-gocache" $(GO_RUN) build \
			-modfile build/ig-enricher.go.mod -trimpath -buildvcs=false \
			-o build/mw-gadget-build ./cmd/mw-gadget-build; \
		HOME="$(IG_HOME)" \
		SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) \
		DOCKER_HOST=unix:///var/run/docker.sock \
		./build/mw-gadget-build \
			--builder-image $(GADGET_BUILDER_IMAGE) \
			--builder-image-pull $(BUILDER_PULL) \
			--output "$(CURDIR)/build/gadget" \
			--tag mw-jvm-syscalls:v1 \
			gadgets/mw-jvm-syscalls; \
		python3 -c 'import json, os, shutil, sys; src=sys.argv[1]; dst=sys.argv[2]; title="mw-jvm-syscalls"; shutil.rmtree(dst, ignore_errors=True); os.makedirs(os.path.join(dst,"blobs","sha256"), exist_ok=True); shutil.copy2(os.path.join(src,"oci-layout"), os.path.join(dst,"oci-layout")); idx=json.load(open(os.path.join(src,"index.json"))); ms=[m for m in idx["manifests"] if m.get("annotations",{}).get("org.opencontainers.image.title")==title]; assert ms, "manifest not found"; seen=set(); q=[m["digest"] for m in ms]; \
		exec("while q:\n d=q.pop()\n if d in seen: continue\n seen.add(d)\n h=d.split(\":\",1)[1]\n sp=os.path.join(src,\"blobs\",\"sha256\",h)\n dp=os.path.join(dst,\"blobs\",\"sha256\",h)\n shutil.copy2(sp,dp)\n try:\n  obj=json.load(open(sp))\n except Exception:\n  continue\n if isinstance(obj,dict):\n  for k in (\"manifests\",\"layers\"):\n   for it in obj.get(k,[]) or []:\n    if isinstance(it,dict) and \"digest\" in it: q.append(it[\"digest\"])\n  cfg=obj.get(\"config\")\n  if isinstance(cfg,dict) and \"digest\" in cfg: q.append(cfg[\"digest\"])\n"); \
		json.dump({"schemaVersion":2,"mediaType":idx["mediaType"],"manifests":[ms[-1]]}, open(os.path.join(dst,"index.json"),"w"))' "$$HOME/.ig/oci-store" "$(OCI_STORE)"; \
		tar -C "$(OCI_STORE)" -cf "$(EMBED_TAR)" .; \
	fi

overlay-unit: deps
	$(GO_RUN) test -race -modfile build/ig-enricher.go.mod $(OVERLAY_TEST_PACKAGES)

unit: gadget overlay-unit
	$(GO_RUN) test -race -modfile build/ig-enricher.go.mod io.mazewall/enricher-core/... ./...

vuln: gadget
	@if ! $(GO_RUN) --exec sh -c 'command -v govulncheck >/dev/null 2>&1'; then \
		$(GO_RUN) install golang.org/x/vuln/cmd/govulncheck@v1.11.0; \
	fi
	# Match build tags/GOOS/GOARCH of shipped binaries; ./cmd/mw-gadget-build is compile-checked in unit.
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS="-modfile=build/ig-enricher.go.mod -mod=readonly -trimpath -buildvcs=false" $(GO_RUN) --exec govulncheck io.mazewall/enricher-core/... ./cmd/mw-ig-enricher ./cmd/prepare-ig ./internal/...

build: gadget
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO_RUN) build \
		-modfile build/ig-enricher.go.mod -trimpath -buildvcs=false \
		-ldflags "-s -w" -o "$(OUTPUT)" ./cmd/mw-ig-enricher

clean:
	chmod -R u+w build 2>/dev/null || true
	rm -rf build internal/igrunner/embed
