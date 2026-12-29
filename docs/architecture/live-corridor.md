---
status: active
owner_packages: ["io.mazewall.enforcer", "io.mazewall.platform.engine"]
last_verified: 2026-12-29
---

# Live Corridor Enforcement (`FrozenStackScoping.Live`)

Live Corridor (historically called Tier E Mode B) enforces fail-closed JNI `open0`/`openat0` Java call-stack corridor checks inside confined `:enforcer` workers, paired with Landlock LSM + Seccomp `USER_NOTIF` + atomic `SECCOMP_IOCTL_NOTIF_ADDFD | SECCOMP_ADDFD_FLAG_SEND`.

For the full historical proposal and 2026-11 qualification log, check out Git tag `archive/pre-doc-prune` (`docs/architecture/proposal-live-stack-scoping.md`). For the consolidated overview alongside the JVMTI-eBPF Stack Profiler, see [JVMTI-eBPF Stack Profiler & Live Corridor](jvmti-ebpf-and-live-corridor.md).

## Architecture

- **Minimal native agent (`libmazewall_live_stack.so`):** Built from `enforcer/native/` (with static `mazewall_live_core`, `-fvisibility=hidden -fvisibility-inlines-hidden`). Exports only `Agent_OnLoad`, `Agent_OnUnload`, and the 4 `mazewall_live_*_v1` functions. Contains zero eBPF, ring-buffer, USDT, or `MZSD`/`MZSE` code, and shares zero C++ sources with `profiler-jvmti-ebpf/native/`.
- **Deployment verification (`MAZEWALL-MANIFEST 2`):** `ProductionDeploymentVerifier.observeV2` verifies the pinned Linux `amd64` JDK, `libnio`/`libjvm` GOT slots, `/proc/self/map_files` + `NT_GNU_BUILD_ID`, and `libmazewall_live_stack.so` hashes/symbols against a manifest produced by `libmazewall_manifest_probe.so`. `LiveCorridorProbeMain` and `LiveCorridorBootstrap` share `LiveCorridorRuntimeWarmup` to warm `open0`, `openat0` (via `SecureDirectoryStream`), a guaranteed `ENOENT` open (`__errno_location` / `JNU_NewObjectByName`), `libsyslookup`, `libmanagement`, `libnet`, and `UNIX` `SocketChannel`. `live_manifest_probe.cpp` strictly pins `open64`/`openat64`/`__errno_location` to `libc` and `JNU_NewObjectByName` to `libjava` so unresolved lazy PLT stubs are never pinned to `libnio`.
- **Two-module JPMS isolation:** Protected launches run `io.mazewall.platform` and `io.mazewall.enforcer` as named boot-layer modules (`--enable-native-access=io.mazewall.platform`, `--illegal-native-access=deny`, `--sun-misc-unsafe-memory-access=deny`), disjoint from `-cp` user app JARs. `corridor-seal` and `capture_startup()` block/reject startup injection env vars (`JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS`, `LD_PRELOAD`, `LD_AUDIT`).
- **Public experimental API (`@MazewallExperimental` + `@ApiStatus.Experimental`):** `LiveCorridorPlan`, `LiveCorridorFrame`, `LiveCorridorEntry`, `LiveCorridorRoute`, `LiveCorridorProvenance`, `PinnedPlanArtifact`, `ReviewedLiveCorridorPlan`, `PinnedArtifactsManifest`, `PinnedManifestEntry`, `LiveCorridorBootstrap` (including `renderProbeSpec` and `loadReviewedPlan`), and `ProtectedLiveOwner`.
- **Unified operator manifest (`mazewall-artifacts/v1`):** `PinnedArtifactsManifest` (`pinned-artifacts.json`) binds `entry`, optional `read_root`/`live_dir`, and SHA-256-pinned `module_path`/`class_path` JARs across `io.mazewall.profiler.api.LiveCorridorCli` (`artifacts-lock`, `corridor-plan`, `corridor-seal`, `version` — published directly in `:profiler` without `-PincludeJvmtiEbpfProfiler=true`), `jvmti-ebpf-tools` (thin delegating wrapper plus `agent-run --artifacts`), and `LiveCorridorBootstrap.renderProbeSpec(...)` for `libmazewall_manifest_probe.so`. `corridor-plan --artifacts` emits `<out>.sha256` atomically; `corridor-seal` deletes its temporary `spec.conf` after the probe JVM exits.
- **Offline plan verification (`ADR-008`):** `LiveCorridorPlanResolver` and `LiveCorridorPlanExporter` verify exact `(owner, name, descriptor)` frames against `jrt:/modules/java.base` and SHA-256-pinned JARs via JDK 25 `java.lang.classfile` (zero classloading), rejecting `invokedynamic` single-target bridges, reflection/implicit frames, and hidden/lambda classes.

## Security Invariants

1. **No `CONTINUE` on path opens:** `open0`/`openat0` traps are mediated exclusively via `ConfinedHelperRelay` and `SECCOMP_IOCTL_NOTIF_ADDFD | SECCOMP_ADDFD_FLAG_SEND`.
2. **Single-use `(invocation, publication)` consumption:** `LiveStackContext` snapshots in worker memory stay read-only. The supervisor (`ConfinedHelperControl.LiveAdmission` + `LiveListenerHandler`) commits consumption only after atomic `ADDFD_FLAG_SEND` returns `Sent`, leaving it unadvanced on `-ENOENT` (`NotificationGone`) or pre-`ADDFD` invalidation so `ERESTARTSYS`/`EINTR` retries succeed cleanly while replays fail closed with `-EPERM`.
3. **Platform threads only (`ADR-003`):** `Thread.isVirtual()` fails closed on Live Corridor workers.
4. **Code-generation integrity:** Any `Instrumentation.retransformClasses` or `redefineClasses` event permanently invalidates the enrolled generation.
5. **Mode normalization:** `mazewall::live::effective_open_mode(flags, mode)` in [open_mode.hpp](../../enforcer/native/include/open_mode.hpp) normalizes non-creating `open0`/`openat0` calls (e.g., `O_RDONLY` with `0666`) to `0` while preserving exact mode bits for `O_CREAT`/`O_TMPFILE`.
6. **Threat-model boundary & unmediated syscalls:** Protects against confused-deputy Java code inside the trusted two-module JVM — not arbitrary native memory writes via unrestricted FFM/Unsafe/JNI (use `:portals:*` for hostile native boundaries). Metadata syscalls (`OPENAT2`, `STAT`, `LSTAT`, `NEWFSTATAT`, `STATX`, `FACCESSAT`, `FACCESSAT2`, `READLINK`, `READLINKAT`) are reported in `unmediated_by_live_corridor` when exporting plans.

## Verification

Verified end-to-end on real kernels in the `confined-helper-kernel` CI lane via `LiveCorridorConfinedIntegrationTest` (`CAP_CHECKPOINT_RESTORE`, `/etc/mazewall/live` `tmpfs` with `mode=0755,uid=$uid,gid=$gid`, `live-stack=only[,live-dir=<abs>]`, 4 concurrent `ADDFD_SEND` workers, tampered JAR/plan refusal, and `OPENAT0_DFD_DENIED`/`UNENROLLED_DENIED`/`OUTSIDE_DENIED`/`SYMLINK_DENIED`/`SYMLINK_NOFOLLOW_DENIED`) using the shared `conformanceWorkloadJar` (`CanonicalCorridorWorkload.EnrolledOperation` with non-lambda `Mode`/`Request`; `LiveCorridorProbeDriver.java` retired). `LiveCorridorSeedToEnforceIntegrationTest` (`rootfulContainerTest`, tagged `conformance:jvmti_ebpf`) executes the real `artifacts-lock -> corridor-plan -> corridor-seal --approve-review -> LiveCorridorProbeMain` CLI pipeline on `conformanceWorkloadJar` (`enrolled-core`) with 4-way differential seed parity (`USER_NOTIF` / `Arch B` / `JVMTI_ONLY` / `JVMTI_EBPF`).
