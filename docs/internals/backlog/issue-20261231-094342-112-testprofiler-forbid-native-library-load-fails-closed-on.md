---
title: "TestProfiler: FORBID_NATIVE_LIBRARY_LOAD fails closed on JDK bin/../lib RPATH segments"
severity: "LOW"
status: "open"
dependencies: []
open_questions: false
---

# [LOW] TestProfiler: FORBID_NATIVE_LIBRARY_LOAD fails closed on JDK bin/../lib RPATH segments

**Context (Problem):** `evaluateNativeLibraryLoad` rejects any path containing a `..` segment before normalizing and checking `java.home`, causing false-positive `FORBID_NATIVE_LIBRARY_LOAD` violations when OpenJDK or native libraries follow JDK RPATH entries such as `<java.home>/bin/../lib/libdl.so.2`.

**Evidence:**
- `testing/src/main/kotlin/io/mazewall/testing/internal/testing/IoBoundaryEffectRules.kt:573-582` checks `".." in path.split('/')` and immediately emits `ViolationRule.FORBID_NATIVE_LIBRARY_LOAD` (`"Native library load check failed closed on '..' traversal in '$path' (${obs.syscall.linuxName})"`) before checking `FdDescriptorTable.isUnderDirectoryRoot(path, JAVA_HOME_ROOTS)`.
- In Tier 2 OSS testing (`docs/internals/research/oss-bug-hunt-findings-tier1-tier2.md`), `aws-crt:0.50.4` cold `<clinit>` (`T2-3A`) triggered this fail-closed violation on `openat('/usr/lib/jvm/java-25-openjdk-amd64/bin/../lib/libdl.so.2')`, even though the resolved path lies inside `java.home`.

**Proposed Fix:**
- Decide whether to keep strict raw-string `..` rejection (fail-closed against symlink-swap TOCTOU where `bin` could theoretically be a symlink elsewhere) OR permit lexically normalized paths **only** when each prefix segment resolves strictly under a read-only `JAVA_HOME_ROOTS` entry via `Path.toRealPath()` without leaving `java.home` (still failing closed on unreadable operands, relative paths, non-existent targets, or symlink escapes outside `java.home`).
- Update `ViolationDiagnostics.kt:91` guidance if semantics change.

**Acceptance Criteria:**
- Regression unit test (and kernel test if live `openat` path differs) verifying both `<java.home>/bin/../lib/...` handling and fail-closed rejection of traversal/symlink escapes outside `java.home`.

---
<!-- id: issue-20261231-094342-112-testprofiler-forbid-native-library-load-fails-closed-on  file: issue-20261231-094342-112-testprofiler-forbid-native-library-load-fails-closed-on.md -->
