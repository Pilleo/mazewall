---
title: "Add :portals:* live PortalWorkerLogSink, SECCOMP_FILTER_FLAG_LOG denial telemetry, and CrossPlatformDevOnly Reattach debugging"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "portals"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/internal/PortalWorkerOutput.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/PortalDenialObservation.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/spi/PortalWorkerLaunchSecurity.kt,portals/worker/src/main/kotlin/io/mazewall/portal/worker/PortalWorkerMain.kt,enforcer/src/main/kotlin/io/mazewall/seccomp/PortalWorkerSeccompComposer.kt,platform/src/main/kotlin/io/mazewall/ffi/NativeConstants.kt"
target_symbols:
  - "PortalWorkerOutput,PortalDenialObservation,PortalDenialSource,PortalWorkerSeccompComposer,PortalWorkerMain,PortalContainmentPolicy.CrossPlatformDevOnly,NativeConstants"
open_questions: false
---

# [MEDIUM] Add :portals:* live PortalWorkerLogSink, SECCOMP_FILTER_FLAG_LOG denial telemetry, and CrossPlatformDevOnly Reattach debugging

**Context:** As identified in [2026-12-26-portals-crossprocess-review.md](../../plans/2026-12-26-portals-crossprocess-review.md) (Sections 1.4, 2.1, 3.1, 4.3, 5.4, and Recommendation 3), contained Portal workers are currently opaque both in production and during local development:

- `PortalWorkerOutput` discards healthy worker output into a crash-only 64-line x 1,024-char ring buffer.
- `PortalWorkerSeccompComposer` returns `EPERM` without kernel audit logging, and `PortalDenialSource` observes `LANDLOCK` only.
- `PortalWorkerLaunchSecurity` blocks `-agentlib:`, `-javaagent:`, attach mechanisms, and `PR_SET_DUMPABLE = 0` + `ProcAccess.NONE` prevent `jstack`/`jcmd`/IDE debuggers from attaching to workers.

**Acceptance Criteria:**
1. **Live rate-limited worker logging (`PortalWorkerLogSink`):**
   - Attach an opt-in `PortalWorkerLogSink` (defaulting to a `System.Logger` adapter or bounded callback) to `PortalWorkerOutput`'s existing stdout/stderr drainer thread (never on the IPC `PortalChannel` / `PortalIo` path).
   - Provide a zero-dependency worker-side JUL / `System.LoggerFinder` bridge emitting closed flat JSON lines (`{"lvl":"WARN","log":"...","msg":"..."}`), parsed on the host with zero reflection/polymorphism.
   - Preserve control-character/ANSI stripping, enforce per-worker token-bucket rate limits (e.g., 64 lines/s and 64 KiB/s with aggregated `dropped=N` counters), and broker-stamp `(group, workerPid, generation)` so workers cannot spoof host log metadata.
2. **Seccomp denial telemetry (`SECCOMP_FILTER_FLAG_LOG`):**
   - Define `SECCOMP_FILTER_FLAG_LOG` (Linux 4.14+) in `platform/.../NativeConstants.kt` (verified against the C ABI oracle if struct/flag constants are checked there) and pass it alongside `SECCOMP_FILTER_FLAG_TSYNC` in `PortalWorkerSeccompComposer` when `PortalDenialObservation` is active.
   - Extend `PortalDenialSource` with `SECCOMP` and update the external audit collector protocol/parser to ingest `AUDIT_SECCOMP` records (`syscall`, `arch`, `code`, `ip`) alongside Landlock denials.
3. **Dev-only inverted Reattach debugging (`CrossPlatformDevOnly`):**
   - Add `PortalWorkerMain --dev-reattach-socket <path>` so developers can launch the worker directly under an IDE debugger ("Debug" button), emitting `MAZEWALL_PORTAL_DEV_REATTACH=<socket>:<nonce>` for the host broker to connect to.
   - Gate Reattach strictly to `PortalContainmentPolicy.CrossPlatformDevOnly`; extend or disable `callTimeoutMs` and `idleTimeoutMs` only while an explicit dev reattach session is active.

**Security Invariants:**
- Never relax `PortalWorkerLaunchSecurity` to allow `-agentlib:`, `-agentpath:`, `-javaagent:`, or `-XX:-DisableAttachMechanism` on managed workers.
- Never add `SECCOMP_FILTER_FLAG_NEW_LISTENER` (`USER_NOTIF`) diagnostic mode to Portal workers (violates `TSYNC` + `NEW_LISTENER` prohibition and introduces `SeccompNotifLoop` deadlock surface).
- Hard-refuse `PortalDevReattach` and `CrossPlatformDevOnly` with `PortalIsolationException` when `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT=true`; verify `SECCOMP_FILTER_FLAG_LOG` preserves `PR_SET_DUMPABLE = 0` and `TSYNC`.
- Bound all log sink allocations and drop excess worker output rather than backpressuring the worker pipe or broker threads.
- Update `docs/architecture/portals.md`, `docs/guides/portal-service-isolation.md`, and `*/api/*.api` (`./gradlew updateKotlinAbi`) in the same commit.

### Focused Verification Gate
- Run `./gradlew :platform:check :enforcer:check :portals:runtime:check :portals:worker:check :portals:runtime:integrationTest :portals:worker:integrationTest validateDocRefs validateBacklog`.

---
<!-- id: issue-20261226-231433-147-add-portals-live-portalworkerlogsink-seccomp-filter-flag  file: issue-20261226-231433-147-add-portals-live-portalworkerlogsink-seccomp-filter-flag.md -->
