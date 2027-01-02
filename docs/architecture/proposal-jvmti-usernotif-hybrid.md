---
status: active
owner_packages: ["dev.mazewall.profiler.api", "dev.mazewall.profiler.internal", "dev.mazewall.enforcer.internal.supervisor"]
last_verified: 2026-12-29
---

# Architecture B: Unprivileged JVMTI-Slot + `USER_NOTIF` Hybrid & Unified Operator Workflow

## 1. Problem Statement

Round 2 review of `:profiler-jvmti-ebpf` (`master` @ `41866ae27`) established two structural gaps:

1. **No single collector combines exact Java descriptors with unprivileged kernel truth.**
   - **JVMTI-eBPF** (`:profiler-jvmti-ebpf`) gives exact `(owner, name, descriptor, bci)` stacks and low hot-path overhead, but requires `CAP_BPF`/root, BTF, initial user-ns, and `x86_64` USDT/`pt_regs`.
   - **`USER_NOTIF`** (`:profiler`) is unprivileged and portable (`x86_64` + `aarch64`) with 100% kernel syscall truth (`policy_eligibility = true`), but only captures `StackTraceElement[]` (missing descriptors and `bci`, ambiguous on overloaded methods) and slows down hot paths via synchronous supervisor traps.
   - **Pure JVMTI** (Track 1) eliminates `CAP_BPF`/BTF/`x86_64` lock-in for Live Corridor seeding (`ADR-008`), but is blind to unhooked native/JNI/FFM syscalls.
2. **Three-step manual operator stitching.** Launching Live Corridor today requires running (a) `libmazewall_manifest_probe.so` with a hand-written `spec.conf`, (b) `agent-run` + `corridor-plan` with repeated `--pin-jar` arguments, and (c) `LiveCorridorBootstrap` with the resulting `distribution.v1`, `startup-binding.v1`, `live-corridors.json`, and SHA-256 hash — with no shared pinned-JAR manifest binding steps (a)–(c).

This proposal specifies **Architecture B** (an optional hybrid collector that keeps eBPF intact as privileged high-rate telemetry) and a **unified pinned-JAR manifest workflow**.

## 2. Architecture B: JVMTI Exact-Descriptor TLS Slot + `USER_NOTIF`

Architecture B reuses the **existing** `USER_NOTIF` supervisor in `:profiler` (`SeccompNotifLoop`) and pairs it with a minimal, read-only JVMTI native agent (no eBPF, no ringbuf, no USDT, no `MZSD`/`MZSE`):

```mermaid
flowchart LR
    subgraph Target["Target JVM (unprivileged, platform threads only)"]
        App["Java call site -> NIO/JDK native boundary"]
        TLS["Per-thread TLS slot\n(seq, gen, depth, frame ids)"]
        App -->|"JVMTI hook writes slot\n(release seq)"| TLS
        App -->|"openat / connect / execve"| Seccomp["Seccomp USER_NOTIF"]
    end
    subgraph Sup["Supervisor (:profiler, unprivileged)"]
        Loop["SeccompNotifLoop\n(kernel syscall truth)"]
        Read["process_vm_readv(tid, slot_addr)\n+ ID_VALID TOCTOU check"]
        Doc["ProfileDocument\n(syscalls: trusted;\nstacks: advisory)"]
    end
    Seccomp -->|"notif_recv"| Loop
    Loop --> Read
    Read -.->|"read-only, seq-checked"| TLS
    Loop --> Doc
    Read --> Doc
```

### Design Mechanics

- **Minimal TLS slot (per platform OS thread):**
  - Fixed-size struct registered once via a single startup handshake (slot pointer + process-local generation + string-table base address).
  - Double-buffered seqlock (`uint64_t seq`: odd = writing, even = stable) in ABI v3 (`kBootstrapVersion = 3`, `kMaxSlots = 4096` demand-paged via `mmap`, `kMaxFrames = 128`, `mw_stack_slot_v1` stride `1088 B`, `mw_stack_tid_dir_v3` dense TID directory at bootstrap offset 48, coalesced incremental dictionary/string reads) holding `binding_kind`, `primary_operand`, and up to 128 compact `(method_entry_id, bci)` entries resolved against a process-local append-only dictionary (`mw_stack_dict_v1`: 24 B header with `slot_overflow_count`, `dict_entry_overflow_count`, `dict_string_overflow_count`, and `truncated_frame_count`, 4096 entries, 1 MiB string pool).
  - Written **only** by the target's minimal JVMTI agent (`profiler/native/src/stack_slot_agent.cpp`) on 17 admitted JDK native boundaries matching `SubprocessUserNotifFilter.TRAPPED_SYSCALLS` (9 `sun.nio.fs.UnixNativeDispatcher`: `open0`, `openat0`, `unlink0`, `unlinkat0`, `mkdir0`, `rmdir0`, `rename0`, `renameat0`, `chmod0`; 2 `sun.nio.ch.Net`: `connect0`, `bind0`; 1 `java.lang.ProcessImpl`: `forkAndExec`; 3 `java.io`: `FileInputStream.open0`, `FileOutputStream.open0`, `RandomAccessFile.open0`; 2 `sun.nio.ch.UnixDomainSockets`: `connect0`, `bind0`) using `GetStackTrace` + exact JNI `(owner, name, descriptor)`.
- **Synchronous supervisor read:**
  - On each `USER_NOTIF` trap for a monitored syscall, `SeccompNotifLoop` records the **kernel-authoritative** syscall number, arguments, and resolved path/fd.
  - It reads the trapped thread's TLS slot via `process_vm_readv` (bounded to the fixed slot size, no unbounded pointer chasing from untrusted memory), checks the seqlock before/after, and re-validates `SECCOMP_IOCTL_NOTIF_ID_VALID` before emitting the record.
  - If the syscall came from unhooked JNI/FFM/C code, the slot is empty or stale — the supervisor still emits the **kernel-observed syscall** with `stack_origin = UNKNOWN` instead of dropping it.
- **Keep and connect:** `:profiler-jvmti-ebpf` remains untouched as the optional privileged high-rate production telemetry backend for teams requiring async ringbuf overhead on Linux `x86_64`.

## 3. Threat Model & Trust Separation

Architecture B preserves every Mazewall security invariant without widening the TCB:

| Surface | Trusted? | `policy_eligibility` | Enforcement Rule |
|---|---|---|---|
| Syscall nr, args, dirfd, path (via `USER_NOTIF` + `ID_VALID`) | **Yes** (kernel witness) | **`true`** for `BillOfBehavior` / syscall allowlist | Authoritative kernel trap; `process_vm_readv` failure fails closed into `coverage.complete = false`. |
| TLS slot `(owner, name, descriptor, bci)` | **No** (tracee-writable memory) | **`false`** (advisory only) | A compromised JVM can forge or omit TLS frames. Raw stacks **never** authorize execution; they may only *seed* `LiveCorridorPlan` after offline `ADR-008` `java.lang.classfile` verification against SHA-256-pinned JARs. |
| Seqlock torn read / missing slot / saturation / `ptrace_denied` | N/A | N/A | Bounded single retry; otherwise record `stack_origin = TORN_OR_UNAVAILABLE` (or `stack_slot_saturation=<counters>` on slot/dict/string/frame overflow) and keep the kernel syscall. `corridor-plan` emits `stack_slot_saturation=` in `review.txt` and fails closed on saturation, `TornOrUnavailable`, or `ptrace_denied` unless `--allow-degraded-stack-slots` is explicitly passed. |
| Unhooked native/JNI/FFM syscalls | **Yes** (kernel witness) | **`true`** (syscall-level) | Caught unconditionally by `USER_NOTIF`; reported with `stack_origin = UNKNOWN` so operators see unhooked surfaces immediately. |

### Loom / Virtual Thread Boundary (`ADR-003`)

- Just like `libmazewall_live_stack.so` and `agent.cpp`, the TLS slot binds to the Linux OS task (`task_struct` / carrier LWP), **not** a Java virtual-thread continuation.
- Slot publication rejects `Thread.isVirtual()` (or marks the slot `VIRTUAL_THREAD_UNSUPPORTED`) so a parked virtual thread can never leak stale `(owner, name, descriptor)` frames onto another virtual thread sharing the same carrier.
- Syscall trapping via `USER_NOTIF` still catches 100% of syscalls from virtual threads at the carrier LWP level.

## 4. Comparison: LOC, Overhead, Portability

| Dimension | `USER_NOTIF` (`:profiler`) | **Architecture B (Hybrid)** | Pure JVMTI (Track 1) | JVMTI-eBPF (`:profiler-jvmti-ebpf`) |
|---|---|---|---|---|
| **Privilege** | Unprivileged | **Unprivileged** | Unprivileged | Root / `CAP_BPF` + BTF |
| **Arch** | `x86_64` + `aarch64` | **`x86_64` + `aarch64`** | `x86_64` + `aarch64` | `x86_64` only (USDT/`pt_regs`) |
| **Stack Fidelity** | `StackTraceElement[]` (no desc/bci) | **Exact `(owner,name,desc,bci)`** | Exact `(owner,name,desc,bci)` | Exact `(owner,name,desc,bci)` |
| **Unhooked Native/FFM** | 100% kernel truth | **100% kernel truth** | Blind (29 bindings only) | Full (`raw_tp`, `UNKNOWN (0)`) |
| **Policy Eligibility** | `true` | Syscalls: **`true`**; stacks: **`false`** | `false` | `false` |
| **Hot-Path Overhead** | High (trap + slow unwind) | Medium (trap + fixed TLS read) | Low (userspace only) | Low (async ringbuf) |
| **Est. New Code** | Existing (~60k LOC `:profiler`) | **~600–900 LOC C++ + ~400–600 LOC Kotlin** | Reuses `agent.cpp` + `MZOB` reader | Existing (~62k LOC module) |

## 5. Unified Operator Workflow (Single Pinned-JAR Digest Manifest)

Today, an operator stitches three separate artifacts and repeats `--pin-jar` paths across steps:

1. `libmazewall_manifest_probe.so` + hand-authored `spec.conf` → `distribution.v1` + `startup-binding.v1`
2. `jvmti-ebpf-tools agent-run` → `profile.json` → `corridor-plan --pin-jar ...` → `live-corridors.json`
3. `LiveCorridorBootstrap` + `libmazewall_live_stack.so` → manually pass `live-dir`, `live-corridors.json`, and SHA-256

### Proposed Contract: Shared `pinned-artifacts.json`

Introduce one small, operator-owned input manifest shared by all three steps (zero new modules, zero auto-authorization):

```json
{
  "schema": "mazewall-artifacts/v1",
  "entry": "com.example.App#handle(Ljava/lang/String;)V",
  "read_root": "/srv/app/data",
  "module_path": [{ "role": "helper", "path": "/opt/lib/platform.jar", "sha256": "..." }],
  "class_path": [{ "role": "app", "path": "/opt/app/app.jar", "sha256": "..." }],
  "native_agents": [{ "role": "stack_slot", "path": "/opt/lib/libmazewall_stack_slot.so", "sha256": "..." }],
  "live_dir": "/etc/mazewall/live"
}
```

Optional `"native_agents"` entries (pinned via `--native-agent <role>=<abs-path>` during `artifacts-lock`) SHA-256-pin native JVMTI `.so` agents alongside JARs so `corridor-seed` and `corridor-seal` verify agent digests before execution.

How the three stages consume it:

1. **Discover (unprivileged):** `LiveCorridorCli corridor-seed --agent <abs>/libmazewall_stack_slot.so --artifacts pinned-artifacts.json --out profile.json -- <java> ...` (optional eBPF/Pure JVMTI modes remain available via `jvmti-ebpf-tools agent-run --mode ebpf|jvmti-only`).
2. **Compile & Verify (`ADR-008`):** `corridor-plan --artifacts pinned-artifacts.json --profile profile.json --out live-corridors.json` resolves every frame against the exact JARs in `pinned-artifacts.json` (verifying their SHA-256 first), prints the untrusted-provenance review diff plus `stack_slot_saturation=` and `unmediated_by_live_corridor`, fails closed on saturation / `TornOrUnavailable` / `ptrace_denied` unless `--allow-degraded-stack-slots` is passed, and emits `live-corridors.json.sha256` and `live-corridors.json.review.txt`.
3. **Probe & Enforce:** `LiveCorridorBootstrap.renderProbeSpec(...)` generates `spec.conf` for `libmazewall_manifest_probe.so` from the same `module_path`/`class_path` entries and binds `live-corridors.json` + its SHA-256 into `MAZEWALL-MANIFEST 2` / `live-dir`, removing the manual hash-copy and duplicate `--pin-jar` flags.

**Fail-closed guarantees:** A missing or mismatched JAR SHA-256 aborts at step 2 *and* step 3. `live-corridors.json` still requires explicit operator review and pinned SHA-256 before `LiveCorridorPlan.loadReviewed(...)` accepts it.

## 6. Phased Adoption & Exit Criteria

1. **Phase 0 (done):** Landed Track 1 (Pure JVMTI unprivileged seeding), Track 2 (`src/tooling` prune), and the two real-kernel E2E tests (non-`--pid=host` container PID-ns + confined seed-to-enforce).
2. **Phase 1 (promoted to `:profiler`):** Architecture B native agent `libmazewall_stack_slot.so` (17 bindings matching `SubprocessUserNotifFilter.TRAPPED_SYSCALLS`; `profiler/native/include/stack_slot_abi.h`, `stack_slot_table.hpp`, `src/stack_slot_agent.cpp`, `stack_slot.map`, staged via `:profiler:distStackSlotNative`, built/tested with CTest + ASan/UBSan in `native-and-agentless`, scanned in CodeQL C++ via `mazewall_stack_slot`) and `:profiler` `JvmtiStackSlotReader` + `SubprocessProfileOptions.builder().jvmtiStackSlotAgent(...)` exposed via `MazewallProfiler.profileProcess(...)`, `dev.mazewall.profiler.api.LiveCorridorCli corridor-seed` (zero-eBPF published CLI in `:profiler`), `AgentCollectionMode.JVMTI_USER_NOTIF`, and `jvmti-ebpf-tools agent-run --agent <abs>/libmazewall_stack_slot.so --mode jvmti-usernotif --out <abs>/profile.json -- <java> ...`, verified unprivileged in CI by `:profiler:stackSlotIntegrationTest` (`ProfilerConformanceIntegrationTest`). All 4 stack-capturing profilers satisfy `LegacyIoContract.FIS_FOS_RAF` (`FIS_FOS_ONLY` and `BLIND_ABSENT` pruned) and `S11_FULL_BOB_PARITY` 4-way differential `BillOfBehavior` equivalence, leaving `S6` raw FFM as the sole documented kernel-vs-userspace boundary.
3. **Phase 2 (done):** Added `--artifacts pinned-artifacts.json` (`mazewall-artifacts/v1`) to `corridor-plan` / `agent-run` and `LiveCorridorBootstrap.renderProbeSpec(...)` in `:enforcer`, keeping existing CLI flags as compatible aliases. See [live-corridor-workflow.md](../guides/live-corridor-workflow.md) for the step-by-step operator guide.
4. **Phase 3 (ABI v4):** Upgraded `libmazewall_stack_slot.so` and `JvmtiStackSlotReader` to sparse-sealed `memfd_create` shared memory (`mw_stack_shm_header_v4`, `22,835,200` bytes, `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`, zero-RSS demand-paged allocation, `ready = 1` release-store at `VMInit`), passed via contiguous `extraChildFd` (`-agentpath:<agent>=shm_fd=<targetChildFd>`, `3` without proxy / `4` with `PreConnectedProxy`) with ABI v3 `bootstrap=<path>` retained as an explicit compatibility path. Expanded the append-only dictionary to `65,536` entries / `16 MiB` with process-private substring interning and per-entry bounded supervisor reads (`<= 4096 B` per string slice), expanded JDK 25 control-plane bindings from 17 to 37 across `libnio.so` and `libjava.so` (`link0`, `symlink0`, `chown0`, `lchown0`, `fchown0`, `fchmod0`, `fchmodat0`, `futimens0`, `utimensat0`, `truncate0`, `Net.socket0`, `UnixDomainSockets.socket0`, `RandomAccessFile.setLength0`, and 7 `UnixFileSystem.*0` methods), and added per-event `unattributedEvents` recording on `BillOfBehavior` / `ProfileDocument` (omitted in JSON when empty).
