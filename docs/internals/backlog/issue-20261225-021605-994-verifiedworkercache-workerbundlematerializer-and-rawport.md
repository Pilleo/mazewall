---
title: "RawPortalClasspathValidation.validateWorkerRuntimeClasspath and WorkerBundleMaterializer extraction permission/trust gaps"
severity: "HIGH"
status: "open"
dependencies: []
component: "portals"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/spi/RawPortalClasspathValidation.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/spi/WorkerBundleMaterializer.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/spi/VerifiedWorkerCache.kt"
target_symbols:
  - "RawPortalClasspathValidation,WorkerBundleMaterializer,VerifiedWorkerCache"
open_questions: false
---

# [HIGH] RawPortalClasspathValidation.validateWorkerRuntimeClasspath and WorkerBundleMaterializer extraction permission/trust gaps

**Context:** Resolved across Waves 1–4: `VerifiedWorkerCache` enforces ancestor `PosixPathTrust` ownership and `0700` private directory creation on new caches, `WorkerBundleMaterializer` unlinks staging trees via `NOFOLLOW_LINKS`, and `RawPortalClasspathValidation.validateHandlerClasspath` enforces parent-directory trust under both `LinuxKernelStrict` and `LinuxContainerSeccompOnly`.

**Remaining open work:**
1. `RawPortalClasspathValidation.validateWorkerRuntimeClasspath` (lines 15–40) still permits mutable exploded directories under `LinuxKernelStrict` and omits `requireNoSymlinkChain` + `VerifiedWorkerCache.isTrustedAncestorChain` (only checking `!Files.isSymbolicLink` on the leaf entry).
2. `WorkerBundleMaterializer` (lines 260, 271) relies on ambient umask inside the `0700` staging dir instead of explicitly applying `0700` on extracted subdirectories and `0400`/`0600` on extracted JARs.
3. `VerifiedWorkerCache` (lines 85–107) only rejects group/world-writable bits on pre-existing cache dirs rather than enforcing exact `0700`.

### Focused Verification Gate
- Run `./gradlew :portals:runtime:check :portals:runtime:integrationTest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021605-994-verifiedworkercache-workerbundlematerializer-and-rawport  file: issue-20261225-021605-994-verifiedworkercache-workerbundlematerializer-and-rawport.md -->
