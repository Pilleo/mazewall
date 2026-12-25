---
title: "VerifiedWorkerCache, WorkerBundleMaterializer, and RawPortalClasspathValidation omit directory ownership/group-write checks and follow symlinks on rollback"
severity: "HIGH"
status: "open"
dependencies: []
component: "portals"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/spi/VerifiedWorkerCache.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/spi/WorkerBundleMaterializer.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/spi/RawPortalClasspathValidation.kt"
target_symbols:
  - "VerifiedWorkerCache,WorkerBundleMaterializer,RawPortalClasspathValidation"
open_questions: false
---

# [HIGH] VerifiedWorkerCache, WorkerBundleMaterializer, and RawPortalClasspathValidation omit directory ownership/group-write checks and follow symlinks on rollback

**Context:** Cache and classpath validators fail to verify ancestor directory UID ownership and absence of group/world write bits, create cache dirs/JARs with ambient umask, permit mutable exploded directories in validateWorkerRuntimeClasspath, and call symlink-following File.deleteRecursively() on rollback.

**Needed:** Enforce full ancestor PosixPathTrust ownership and non-group/world-writable checks, create cache dirs with 0700 and JARs with 0400/0600, reject production directory classpath entries, and unlink rollback trees with NOFOLLOW_LINKS.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Portals (`:portals:runtime` cache & classpath validation)
- **Execution Phase:** Phase A (Immediate Parallel — `portals/runtime/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `VerifiedWorkerCache.kt:7-23`, `WorkerBundleMaterializer.kt:52, 207, 218`, `RawPortalClasspathValidation.kt:11-87`: fail to verify ancestor directory UID ownership (`{currentUid(), 0}`) and non-group/world-writability (`PosixPathTrust`), create cache directories/JARs with ambient umask, permit mutable exploded directories in `validateWorkerRuntimeClasspath`, and use symlink-following `File.deleteRecursively()` on rollback.

### Implementation Blueprint
1. Validate the full ancestor directory chain via `PosixPathTrust` (no symlinks, owned by `{currentUid(), 0}`, no group/others write — allowing sticky root `/tmp` only when the owned leaf cache root is `0700` owned by `currentUid()`).
2. Create cache directories with explicit `0700` and materialized JARs with `0400`/`0600`, reject exploded directories in production `RawPortal` runtime classpaths, and replace `deleteRecursively()` with a `NOFOLLOW_LINKS` directory-walk unlink.

### Module Boundary & Parallel-Agent Guardrails
- Touch `portals/runtime/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :portals:runtime:check :portals:runtime:integrationTest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021605-994-verifiedworkercache-workerbundlematerializer-and-rawport  file: issue-20261225-021605-994-verifiedworkercache-workerbundlematerializer-and-rawport.md -->
