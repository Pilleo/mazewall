# `profiler/ig-enricher`

Standalone Go/eBPF JVM syscall enricher built programmatically on top of **Inspektor Gadget** (`runtime/local` + `oci-handler` + `localmanager` + `ustack` with `UseOtelEbpfProfiler=true`) and the **OTel eBPF profiler** HotSpot unwinder.

## What It Includes

- **`cmd/prepare-ig/` + `../enricher-core/` + `patches/`**: Uses shared zero-IG/zero-OTel `profiler/enricher-core/` (`allowlist`, `preflight`, `discovery`, `schema`, `aggregate`, `overlay`). Content-addressed overlay preparer and SHA-256 verifier enforces `ValidateGoModPin` fail-closed against `go.mod` drift for:
  - `github.com/inspektor-gadget/inspektor-gadget` (`v0.58.1-0.20261223162438-7eb6e346efda`) with `patches/ig-otel-resolve-short-stacks.patch`
  - `github.com/inspektor-gadget/opentelemetry-ebpf-profiler` (`v0.0.202650-0.20261208150058-69731273afc6`) with the 5 shared `../enricher-core/patches/otel/` patches:
    - `pr-2251-hotspot-ptrcheck.patch`
    - `ig-generic-params-ringbuf-drop.patch`
    - `hotspot-recordingreader-growth.patch`
    - `hotspot-pcdesc-stride.patch`
    - `hotspot-scope-bounds.patch`
  - Rebuilds `support/ebpf/tracer.ebpf.amd64` with LLVM 18 inside the pinned `gadget-builder` image and stamps `.mw-ebpf-stamp.json`.
  - Writes `build/ig-enricher.go.mod` with local `replace` directives (plus `github.com/notaryproject/notation-go => github.com/inspektor-gadget/notation-go v1.3.3`).
- **`gadgets/mw-jvm-syscalls/`**: Full-surface x86-64 kprobe gadget using `<gadget/user_stack_map.h>` (`gadget_get_user_stack_from_kprobe`). Hooks:
  - File opens & mutations: `openat`, `openat2`, `unlink`, `unlinkat`, `rmdir`, `mkdir`, `mkdirat`, `rename`, `renameat`, `renameat2`
  - Network: `connect`, `bind` (IPv4/IPv6/UNIX + socket type/proto)
  - Process exec: `clone`, `clone3`, `vfork`, `execve`, `execveat` (parent-spawn correlation + opt-in `--capture-argv` redacted via `schema.RedactArgv`, default `false`)
  - Includes `target_pids`/`target_cgroups` allowlist maps, `--cgroup-id` isolation enforcement (`CheckCgroupIDIsolation` + `VerifyCgroupTargets`), per-`(cgroup, syscall)` 64-bit atomic token-bucket cooldown, and `selected_counts` per-CPU counters.
  - Built reproducibly via `mw-gadget-build` and embedded via `//go:embed` (`internal/igrunner/embed/gadget.oci.tar`, gitignored).
- **`cmd/mw-ig-enricher/` + `internal/`**:
  - Zero runtime Docker or `~/.ig` dependency.
  - Emits `DeltaDocument` (`--output`, `--output-dir delta-*.v1.json`) compatible with `mw-kubescape-merge` and `sbob reconcile`.
  - Emits `mw-ig-event.v1` NDJSON lines (`--ndjson-out`).

## Usage

```bash
make deps    # prepare & patch overlays + rebuild tracer.ebpf.amd64
make gadget  # build & embed mw-jvm-syscalls OCI archive
make unit    # run race-enabled unit tests
make vuln    # run govulncheck
make build   # build static linux/amd64 binary at build/mw-ig-enricher
make clean   # remove build/ and embedded gadget artifact
```

End-to-end live container verification:

```bash
./scripts/local-ig-sbob-e2e.sh
```
