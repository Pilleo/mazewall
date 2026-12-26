---
title: "Add native .so (JNI/FFM) isolation via static Native Image workers or broker-pinned 0500 bundles and named guest adapter module"
severity: "ENHANCEMENT"
status: "open"
dependencies: []
component: "portals"
target_files:
  - "portals/worker/src/main/kotlin/io/mazewall/portal/worker/PortalNativeWorkerMain.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/ProcessBroker.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/internal/PortalPreExecLauncher.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/spi/PortalWorkerLaunchSecurity.kt,enforcer/src/main/kotlin/io/mazewall/landlock/SubprocessLandlockComposer.kt,enforcer/src/main/kotlin/io/mazewall/seccomp/PortalWorkerSeccompComposer.kt"
target_symbols:
  - "PortalNativeWorkerMain,ProcessBroker,PortalPreExecLauncher,PortalWorkerLaunchSecurity,PortalWorkerModulePath,SubprocessLandlockComposer,PortalWorkerSeccompComposer"
open_questions: false
---

# [ENHANCEMENT] Add native .so (JNI/FFM) isolation via static Native Image workers or broker-pinned 0500 bundles and named guest adapter module

**Context:** As documented in [2026-12-26-portals-crossprocess-review.md](../../plans/2026-12-26-portals-crossprocess-review.md) (Sections 1.3, 2.1, 4.1, 4.2, 5.2, and Recommendation 5), isolating memory-unsafe native C/C++ libraries (`ffmpeg`, `libvips`, `sqlite`, `zstd`, `libxml2`, `turbojpeg`) is a primary reason JVM operators adopt OS-process isolation, yet `:portals:*` currently locks out all third-party JNI/FFM libraries:

- `PortalWorkerLaunchSecurity` unconditionally bans `--enable-native-access`, `-Djava.library.path=`, and `LD_LIBRARY_PATH`; `PortalPreExecLauncher` grants native access only to `io.mazewall.platform,io.mazewall.enforcer` while guest code runs in an unnamed `URLClassLoader`.
- `SubprocessLandlockComposer.addReadWriteGrants` omits `LANDLOCK_ACCESS_FS_EXECUTE` on `EphemeralDir`, blocking self-extracting JNI `.so` libraries.
- `PortalNativeWorkerMain` (13.3 ms cold start, 17.4 MiB RSS, strict W^X `allowMmapExec = false`) is not wired into `ProcessBroker` / `Portals.isolate`.

**Acceptance Criteria:**
1. **Path A — Static GraalVM Native Image worker backend (preferred):**
   - Wire `PortalNativeWorkerMain` as a first-class `ProcessBroker` / `Portals.isolate` backend supporting statically linked C libraries (`@CFunction` / `jextract` wrappers) over the existing FD-3 `PortalChannel` wire protocol, preserving `allowMmapExec = false` (`allowDynamicSharedLibs = false`), ~13.3 ms cold start, ~17.4 MiB RSS, and optional `OneShot` / `--isolate-per-call`.
2. **Path B — Hardened HotSpot native library bundle (`PortalNativeLibrarySpec`):**
   - Add an explicit opt-in `PortalNativeLibrarySpec` declaring exact immutable `.so` artifacts, their SHA-256 digests, build-time resolved ELF `DT_NEEDED` dependency closure, and the thin named JPMS guest adapter module name (`<guest.adapter.module>`).
   - Broker verifies SHA-256 and `DT_NEEDED` closure before launch, pins immutable `.so` files in a broker-owned `0500` directory with `PathPin.Pinned(dev, ino)` read-only + execute Landlock grants (`SubprocessLandlockComposer`), injects `-Djava.library.path=<pinnedDir>` strictly **after** `validateWorkerJvmArgs`, and emits `--enable-native-access=io.mazewall.platform,io.mazewall.enforcer,<guest.adapter.module>` with that thin adapter module placed on `--module-path` (verified by SHA-256 + `module-info.class`).
3. Add end-to-end kernel integration tests demonstrating both (a) confined native library execution inside a worker and (b) fail-closed rejection of tampered SHA-256, unlisted `DT_NEEDED` library, writable `.so` directory, or `ALL-UNNAMED` native access attempts.

**Security Invariants:**
- **Never** grant `--enable-native-access=ALL-UNNAMED` (`PortalPreExecLauncher.kt:122`); untrusted transitive guest JARs in the unnamed `URLClassLoader` must never inherit JNI/FFM access.
- **Never** grant `LANDLOCK_ACCESS_FS_EXECUTE` on writable `EphemeralDir` (`SubprocessLandlockComposer.kt:444-462`); W^X separation between writable scratch and immutable `0500` pinned `.so` directories is mandatory.
- **Never** permit post-`TSYNC` `dlopen` (`allowMmapExec = true`) inside GraalVM Native Image workers (`PortalWorkerSeccompComposer.kt:112`); Native Image C libraries must be statically linked.
- **Never** introduce a C-level `ForkServer` zygote for Native Image workers (shared ASLR/stack canaries across untrusted siblings; use `standbyWorkers`).
- **Never** expose arbitrary `libffi` symbol dispatch or raw caller Seccomp syscall predicates (`PolicyBuilder::AddPolicyOnSyscall`).
- Update `docs/architecture/portals.md`, `docs/guides/portal-service-isolation.md`, and `*/api/*.api` (`./gradlew updateKotlinAbi`) in the same commit.

### Focused Verification Gate
- Run `./gradlew :enforcer:check :portals:runtime:check :portals:worker:check :portals:runtime:integrationTest :portals:worker:integrationTest validateDocRefs validateBacklog` (plus `:portals:worker:nativeWorkerImage` where GraalVM native-image is installed).

---
<!-- id: issue-20261226-231433-957-add-native-so-jni-ffm-isolation-via-static-native-image  file: issue-20261226-231433-957-add-native-so-jni-ffm-isolation-via-static-native-image.md -->
