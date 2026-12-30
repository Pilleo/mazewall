---
title: "Profiler processWide TSYNC USER_NOTIF self-deadlocks under cgroup v2 cpu.max quotas"
severity: "HIGH"
status: "open"
dependencies: []
target_files:
  - "platform/src/main/kotlin/io/mazewall/platform/seccomp/daemon/SeccompSessionHandler.kt"
target_symbols:
  - "SeccompSessionHandler"
open_questions: false
---

# [HIGH] Profiler processWide TSYNC USER_NOTIF self-deadlocks under cgroup v2 cpu.max quotas

**Context:** Under cgroup v2 `cpu.max` quotas (both `scripts/gradlew-polite`'s `mazewall-build.slice` with `CPUQuota=1000%` and containers/K8s pods with CPU limits), HotSpot's `CgroupV2Subsystem::cpu_quota()` re-opens `/sys/fs/cgroup/.../cpu.max` every 20ms on `os::active_processor_count()`. When `Profiler.profile(processWide = true)` runs under `TSYNC` `USER_NOTIF`, `trace-listener` hits `openat(..., cpu.max, O_RDONLY|O_CLOEXEC)` while `ProfilerDaemon` is in single-in-flight `WaitingForAck` with `pfd1.setFd(-1)`, causing a 30s `NOTIFICATION_TIMEOUT_MS` self-deadlock.

- **Observed evidence (`UserNotifParityIntegrationTest` inside `mazewall-build.slice`):**
  - `/proc/<pid>/task/*/wchan` at `t=15s`: both `mazewall-profiler-worker` and `trace-listener` are blocked in `wchan=__seccomp_filter`, and `SIGQUIT` cannot reach a safepoint.
  - `strace -f -e trace=openat,...`: `trace-listener` enters `openat(AT_FDCWD, "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/mazewall.slice/mazewall-build.slice/cpu.max", O_RDONLY|O_CLOEXEC <unfinished ...>` while `SeccompSessionHandler` holds `pfd1.setFd(-1)` for `NOTIFICATION_TIMEOUT_MS = 30_000L`.
  - After 30s expiry, the daemon closes the notification stream (`Profiler ACK failed: errno=32`), and `libextnet.so` load fails with `ENOSYS` → `UnsatisfiedLinkError: no extnet in system library path`.
- **Affected files:**
  - `platform/src/main/kotlin/io/mazewall/platform/seccomp/daemon/SeccompSessionHandler.kt`
  - `profiler/src/main/kotlin/io/mazewall/profiler/internal/engine/ProfilerSessionHandler.kt`
  - `profiler/src/main/kotlin/io/mazewall/profiler/internal/engine/ProfilerNoiseClassifier.kt`
  - `profiler/src/freshJvmTest/kotlin/io/mazewall/profiler/UserNotifParityIntegrationTest.kt`
  - `scripts/gradlew-polite`
- **Workaround:** Run local Gradle verification outside `mazewall-build.slice` with `MAZEWALL_DISABLE_SYSTEMD_SLICE=1 ... --no-daemon` (`pre-push` already sets `MAZEWALL_POLITE_NO_PRIORITY=1`, and CI Podman currently runs without a finite `cpu.max` quota).

**Needed:**
- Reproduce `UserNotifParityIntegrationTest` inside `mazewall-build.slice` (or a finite cgroup v2 `--cpus` container).
- Either allow concurrent/re-entrant reactor handling for non-blocking cgroup noise opens or prevent `trace-listener` from triggering HotSpot cgroup `cpu.max` opens under `TSYNC`.
- **Acceptance criteria:** `UserNotifParityIntegrationTest` and `:profiler:freshJvmTest` pass reliably inside a cgroup v2 scope with a finite `cpu.max` quota (e.g., `mazewall-build.slice` / container `--cpus`), without weakening `NOTIFICATION_TIMEOUT_MS` or fail-closed semantics.

---
<!-- id: issue-20261230-112858-641-profiler-processwide-tsync-user-notif-self-deadlocks-und  file: issue-20261230-112858-641-profiler-processwide-tsync-user-notif-self-deadlocks-und.md -->
