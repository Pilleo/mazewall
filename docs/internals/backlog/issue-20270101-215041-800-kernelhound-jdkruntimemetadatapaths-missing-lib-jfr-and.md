---
title: "kernelhound JdkRuntimeMetadataPaths missing lib/jfr and trailing-slash followLeaf nit"
severity: "LOW"
status: "open"
dependencies: []
open_questions: false
---

# [LOW] kernelhound JdkRuntimeMetadataPaths missing lib/jfr and trailing-slash followLeaf nit

**Context:** Two small gaps were observed during PR `#1063` review and Tier 12 dogfooding of `dev.mazewall:kernelhound`:

1. **`${java.home}/lib/jfr/` missing from `JdkRuntimeMetadataPaths`:** Running `EmbeddedStorage.start(...)` on EclipseStore `4.4.0` with `IoBoundarySpec.confinedScratch(storeDir).ignoreJdkRuntimeMetadataReads(true)` emitted `14` `FORBID_DISK_IO` hits in both Tier 12 archived runs (`6` in an earlier run) solely on JDK Flight Recorder metadata: `${java.home}/lib/jfr` (`openat`/`getdents64`), `${java.home}/lib/jfr/default.jfc` (`statx`/`openat`), and `${java.home}/lib/jfr/profile.jfc` (`statx`/`openat`). These are read-only JDK runtime metadata files under `lib/` (see `kernelhound/src/main/kotlin/dev/mazewall/kernelhound/internal/testing/JdkRuntimeMetadataPaths.kt:162-171`).
2. **Trailing-slash `followLeaf` nit from PR `#1063` review:** At `kernelhound/src/main/kotlin/dev/mazewall/kernelhound/internal/testing/IoBoundaryObservation.kt:177-181`, `JdkRuntimeMetadataPaths.isExemptRead(...)` passes `followLeaf = AllowedWritePathGuard.followsLeafSymlink(obs, isSecondaryPath)` without `|| path.endsWith('/')` (POSIX treats paths with a trailing slash as following a leaf symlink even when `O_NOFOLLOW` / `AT_SYMLINK_NOFOLLOW` is set).

**Needed:**
- Add narrow read-only allowance for `lib/jfr` directory and `lib/jfr/*.jfc` files (still symlink-target-validated via `isResolvedTargetAllowed`) in `JdkRuntimeMetadataPaths.kt` with unit tests verifying escaping symlinks planted inside `lib/jfr/` remain rejected.
- Pass `followLeaf = AllowedWritePathGuard.followsLeafSymlink(obs, isSecondaryPath) || (path?.endsWith('/') == true)` at `IoBoundaryObservation.kt:180` with a unit test.

---
<!-- id: issue-20270101-215041-800-kernelhound-jdkruntimemetadatapaths-missing-lib-jfr-and  file: issue-20270101-215041-800-kernelhound-jdkruntimemetadatapaths-missing-lib-jfr-and.md -->
