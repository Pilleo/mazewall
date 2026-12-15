---
title: "Eliminate split packages between platform and enforcer for JPMS module-info"
severity: "MEDIUM"
status: "open"
priority: normal
dependencies: []
component: "enforcer"
target_modules:
  - ":platform"
  - ":enforcer"
open_questions: false
---

# [MEDIUM] Eliminate split packages between platform and enforcer for JPMS module-info

**Context:** `:platform`, `:enforcer`, `:profiler`, `:portals:runtime`, `:portals:worker`, `:portals:codegen`, and `:integrations:spring:*` declare `Automatic-Module-Name` in `META-INF/MANIFEST.MF`, but explicit JPMS `module-info.java` descriptors cannot be compiled yet because five packages are split across `:platform` and `:enforcer`:
- `io.mazewall.ffi`
- `io.mazewall.ffi.internal`
- `io.mazewall.ffi.memory`
- `io.mazewall.ffi.networking`
- `io.mazewall.seccomp`

Modular JDK 25 consumers therefore cannot yet place Mazewall on `--module-path` with full `module-info` resolution (and `--enable-native-access=io.mazewall.platform`).

**Needed:** Move or repackage the split-package declarations in `:enforcer` (36 files) so every package belongs to a single Gradle module without breaking supported public APIs (`checkKotlinAbi` and `verifySupportedApiSurface`), add `verifyPackageTopology` / JPMS split-package validation, and add `module-info.java` descriptors to `:platform`, `:enforcer`, `:profiler`, and `:portals:*`.

Verify with `./gradlew :unitCheck :verifyPackageTopology :verifyGradleReproducibility`.

---
<!-- id: issue-20261215-125826-720-eliminate-split-packages-between-platform-and-enforcer-f  file: issue-20261215-125826-720-eliminate-split-packages-between-platform-and-enforcer-f.md -->
