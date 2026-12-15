SHELL := /bin/bash
GO ?= go
DOCKER ?= docker
DOCKER_HOST_ARG ?=
GOVULNCHECK ?= govulncheck
OUTPUT ?= build/mw-hotspot-collector
SOURCE_DATE_EPOCH ?= 1790985600
BUILDER_PULL ?= missing
OCI_STORE ?= $(CURDIR)/build/oci-store
GO_IMAGE = $(shell $(GO) run ./cmd/mw-collector-tools image --key go)
GADGET_BUILDER = $(shell $(GO) run ./cmd/mw-collector-tools image --key gadget_builder)

OVERLAY_TEST_PACKAGES := \
	go.opentelemetry.io/ebpf-profiler/interpreter \
	go.opentelemetry.io/ebpf-profiler/interpreter/hotspot \
	go.opentelemetry.io/ebpf-profiler/kallsyms \
	go.opentelemetry.io/ebpf-profiler/libpf \
	go.opentelemetry.io/ebpf-profiler/periodiccaller \
	go.opentelemetry.io/ebpf-profiler/processmanager \
	go.opentelemetry.io/ebpf-profiler/processmanager/ebpf \
	go.opentelemetry.io/ebpf-profiler/processmanager/execinfomanager \
	go.opentelemetry.io/ebpf-profiler/support \
	go.opentelemetry.io/ebpf-profiler/tracer \
	github.com/inspektor-gadget/inspektor-gadget/cmd/ig/utils \
	github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/containerd \
	github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/runtime-client \
	github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/testutils \
	github.com/inspektor-gadget/inspektor-gadget/pkg/datasource \
	github.com/inspektor-gadget/inspektor-gadget/pkg/operators \
	github.com/inspektor-gadget/inspektor-gadget/pkg/operators/ebpf \
	github.com/inspektor-gadget/inspektor-gadget/pkg/operators/localmanager \
	github.com/inspektor-gadget/inspektor-gadget/pkg/symbolizer \
	github.com/inspektor-gadget/inspektor-gadget/pkg/symbolizer/debuginfod \
	github.com/inspektor-gadget/inspektor-gadget/pkg/symbolizer/otel \
	github.com/inspektor-gadget/inspektor-gadget/pkg/symbolizer/symtab

.PHONY: deps unit overlay-unit vuln build container-build gadget bundle verify-bundle install
deps:
	$(GO) run ./cmd/mw-collector-tools prepare

overlay-unit: deps
	$(GO) test -race -modfile build/experiment.go.mod $(OVERLAY_TEST_PACKAGES)

unit: deps overlay-unit
	$(GO) test -race -modfile build/experiment.go.mod ./...

vuln: deps
	GOFLAGS='$(GOFLAGS) "-modfile=$(CURDIR)/build/experiment.go.mod" -mod=readonly' $(GOVULNCHECK) ./...

build: deps
	patch=$$($(GO) run ./cmd/mw-collector-tools patch-id) && \
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -modfile build/experiment.go.mod -trimpath -buildvcs=false \
		-ldflags "-s -w -X io.mazewall/experiments/hotspot-agentless/internal/capture.GadgetPatchSHA=$$patch" \
		-o "$(OUTPUT)" ./cmd/mw-hotspot-collector

container-build: deps
	$(DOCKER) $(DOCKER_HOST_ARG) run --rm --user $$(id -u):$$(id -g) \
		-e GOCACHE=/tmp/go-build -e GOPATH=/tmp/go -e HOME=/tmp \
		-e CGO_ENABLED=0 -e GOOS=linux -e GOARCH=amd64 \
		-e GADGET_PATCH_ID="$$($(GO) run ./cmd/mw-collector-tools patch-id)" \
		-v "$$(pwd):/work" -w /work $(GO_IMAGE) \
		sh -c 'go build -modfile build/experiment.go.mod -trimpath -buildvcs=false -ldflags "-s -w -X io.mazewall/experiments/hotspot-agentless/internal/capture.GadgetPatchSHA=$$GADGET_PATCH_ID" -o build/mw-hotspot-collector ./cmd/mw-hotspot-collector'

gadget:
	mkdir -p build/gadget
	SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) $(GO) run ./cmd/mw-gadget-build --builder-image $(GADGET_BUILDER) \
		--builder-image-pull $(BUILDER_PULL) --output "$$(pwd)/build/gadget" \
		--tag mw-hotspot-openat:v1 gadgets/openat-stack
	image=$$($(GO) run ./cmd/mw-collector-tools oci-ref --store "$(OCI_STORE)" --name mw-hotspot-openat:v1) && printf '%s\n' "$$image" > build/gadget-image.ref

bundle: container-build gadget
	$(GO) run ./cmd/mw-collector-tools pack --collector build/mw-hotspot-collector --store "$(OCI_STORE)" --image "$$(cat build/gadget-image.ref)" --output build/assets

verify-bundle:
	$(GO) run ./cmd/mw-collector-tools verify --bundle build/assets

install:
	$(GO) run ./cmd/mw-collector-tools install --bundle build/assets --output "$(DESTDIR)"
