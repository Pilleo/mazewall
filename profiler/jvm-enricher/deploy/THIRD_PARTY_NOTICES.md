# Third-Party Notices (`profiler/jvm-enricher`)

This distribution bundles statically compiled userspace binaries alongside dual-licensed eBPF object code for Linux kernel tracing.

1. **MazeWall JVM Stack Enricher (`mw-jvm-enricher`, `mw-kubescape-merge`)**
   - Userspace Go sources: Apache License 2.0 (see `/licenses/LICENSE`).
   - Kernel eBPF C sources (`bpf/jvm_enricher.bpf.c`) and ELF object (`internal/otelwire/jvm_enricher_bpfel.o`): Dual BSD-2-Clause / GNU General Public License v2.0 (`Dual BSD/GPL`).

2. **`github.com/inspektor-gadget/opentelemetry-ebpf-profiler`** (`v0.0.202611-0.20260715114040-ef6cf29492c8`, forked from `go.opentelemetry.io/ebpf-profiler`)
   - Userspace Go packages: Apache License 2.0.
   - Embedded eBPF object (`support/ebpf/tracer.ebpf.*`): GNU General Public License v2.0 / Dual BSD/GPL.
   - Local patch overlays live in `profiler/jvm-enricher/patches/` (`otel-correlation-ids.patch`, `otel-quality-identity-bounds.patch`) and `profiler/jvm-enricher/patches/profiler-additions/`.

3. **`github.com/cilium/ebpf`** (`v0.22.0`)
   - MIT License.

4. **`golang.org/x/sys`** (`v0.51.0`) and Go standard library
   - BSD-3-Clause License.

5. **`go.yaml.in/yaml/v3`** (`v3.0.6`, included in `mw-kubescape-merge` only)
   - MIT License / Apache License 2.0.
