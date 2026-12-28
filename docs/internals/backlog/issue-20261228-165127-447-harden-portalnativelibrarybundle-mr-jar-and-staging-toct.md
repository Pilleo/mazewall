---
title: "Harden PortalNativeLibraryBundle MR-JAR and staging TOCTOU and WorkerBundleMaterializer jar check"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "portals"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/internal/PortalNativeLibraryBundle.kt"
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/spi/WorkerBundleMaterializer.kt"
target_symbols:
  - "verifyExplicitModuleDescriptor"
  - "verifyLibraryArtifact"
  - "safeOutput"
open_questions: false
---

# [MEDIUM] Harden PortalNativeLibraryBundle MR-JAR and staging TOCTOU and WorkerBundleMaterializer jar check

**Context:** Wave 5 security audit (#421 items 2, 3, 7) identified three hardening gaps in :portals:runtime: (1) PortalNativeLibraryBundle.verifyExplicitModuleDescriptor (lines 176-196) reads only root module-info.class via ZipFile.getEntry; on JDK 25 a Multi-Release JAR with META-INF/versions/<N>/module-info.class overrides the root descriptor at module-load time, bypassing !descriptor.isOpen and module name checks. (2) verifyLibraryArtifact (lines 98-116, 156-170, 198-220) checks SHA-256 and parses ELF on the mutable source path (dev/ino only; FORBIDDEN_FILE_MODE_BITS allows 0200 owner-write) before copying into the 0700 staging dir; verifyAdapterModule also leaves the worker loading the adapter JAR from its original path instead of copying it into the sealed 0500 staging dir. (3) WorkerBundleMaterializer.safeOutput (line 264) uses case-sensitive .endsWith(".jar") whereas copyEntry (line 303) and PortalClasspathSnapshots.isJarFileName (line 118) use ignoreCase = true, allowing mixed-case .JAR entries in lib/ to skip PortalWorkerBundleFormat.requireLibraryName.

**Needed:** Verify with ./gradlew :portals:runtime:test --tests "*PortalNativeLibraryBundle*" --tests "*WorkerBundle*".

---
<!-- id: issue-20261228-165127-447-harden-portalnativelibrarybundle-mr-jar-and-staging-toct  file: issue-20261228-165127-447-harden-portalnativelibrarybundle-mr-jar-and-staging-toct.md -->
