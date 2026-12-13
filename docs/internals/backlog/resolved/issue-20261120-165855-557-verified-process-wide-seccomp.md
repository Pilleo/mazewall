---
title: "Verified process-wide Seccomp"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "enforcer"
target_modules: []
target_files: []
target_symbols: []
open_questions: false
updated: "2026-12-13"
---

# 🟡 [Severity: HIGH]: Verified process-wide Seccomp

**Context:**
Harden the existing security boundaries: process-wide seccomp installation must require TSYNC success, prove coverage of existing and new threads, and fail closed rather than silently accepting thread-only fallback. (Java4Shell-hardening roadmap P0 #1)

**Needed:**
1. 1. Reproduce any silent thread-only fallback and confirm no verified process-wide installation path exists. 2. Implement TSYNC success requirement and thread coverage proof in the installer. 3. Add kernel-aware tests across supported JDKs and container runtimes. 4. Wire into required readiness gates. 5. Run owning focused checks and the project completion gate.

## Resolution (2026-12-13)

- `ProcessFilterInstaller.install` fails closed when `SECCOMP_FILTER_FLAG_TSYNC` is unsupported (`ProcessFilterInstaller.kt:237`) and refuses virtual-thread installation without installing any filter.
- Added fresh-JVM kernel integration matrix `enforcer/src/integrationTest/kotlin/io/mazewall/enforcer/ProcessLockdownKernelTest.kt` (`@NeedsFreshJvm`, `@EnabledIfLinuxAndSupported`) verifying across all four `ProcessLockdown.Preset`s (`ELASTICSEARCH`, `OPENSEARCH`, `MAZEWALL`, `MAZEWALL_STRICT`) with `RuntimeProfile.HOTSPOT_JIT`:
  - pre-existing background threads transition from `Seccomp: 0` to `Seccomp: 2` under `TSYNC` and fail `ProcessBuilder("/bin/true").start()` with `EPERM`;
  - newly spawned platform threads, Virtual Threads, `ForkJoinPool.commonPool()`, and post-lockdown HotSpot JIT warm-up continue working while binary exec is denied across all threads;
  - repeated install is idempotent (`filterDepth` unchanged) and virtual-thread install refusal leaves `/proc/self/status` `Seccomp: 0`.
- Verified: `./gradlew -PmazewallKernelLane=BASELINE :enforcer:integrationTestFreshJvm --tests io.mazewall.enforcer.ProcessLockdownKernelTest :enforcer:ktlintCheck :detektWarningRatchet --console=plain` (`3 tests, 0 skipped, 0 failures`), plus `:enforcer:processLockdownConsumerTest` / `:lockdownConsumerCheck` across JDK 22 & 25.
---
<!-- id: issue-20261120-165855-557-verified-process-wide-seccomp  file: issue-20261120-165855-557-verified-process-wide-seccomp.md -->
