---
title: "Add zero-plumbing PortalClasspath resolver via VerifiedWorkerCache snapshots and Spring Boot BOOT-INF/lib allowlist"
severity: "HIGH"
status: "open"
dependencies: []
component: "portals"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/Portals.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/spi/RawPortalClasspathValidation.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/spi/VerifiedWorkerCache.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/internal/PortalPreExecLauncher.kt"
target_symbols:
  - "Portals.resolveClasspaths,Portals.codeSourcePathOrNull,RawPortalClasspathValidation,VerifiedWorkerCache,PortalWorkerModulePath"
open_questions: false
---

# [HIGH] Add zero-plumbing PortalClasspath resolver via VerifiedWorkerCache snapshots and Spring Boot BOOT-INF/lib allowlist

**Context:** As documented in [2026-12-26-portals-crossprocess-review.md](../../plans/2026-12-26-portals-crossprocess-review.md) (Sections 1.2, 3.6, 5.1, and Recommendation 2), day-1 `:portals:*` adoption is blocked by manual worker classpath plumbing:

- Consumers currently write ~55 lines of custom Gradle `sourceSet`/`workerJar`/`CommandLineArgumentProvider` glue or pass `-D...workerClasspath` explicitly at runtime.
- `Portals.resolveClasspaths` only locates the 5 trusted Mazewall runtime JARs when they exist as individual non-symlinked `.jar` files with real `module-info.class` descriptors on `jdk.module.path`/`java.class.path`.
- `RawPortalClasspathValidation` rejects exploded IDE/Gradle/Maven output directories (`build/classes`, `target/classes`), symlinked ancestor trees, and Spring Boot nested fat-JARs (`jar:nested:` / `BOOT-INF/lib/*.jar`), where `Portals.codeSourcePathOrNull` returns `null`.

**Acceptance Criteria:**
1. Introduce a `PortalClasspath` resolver backed by `VerifiedWorkerCache` (`0700` owner-only cache root, non-UPG ancestor validation) that runs **before** Landlock installation:
   - **Exploded directories (IDE / Gradle / Maven tests):** Deterministically pack declared exploded class/resource directories into content-hashed immutable `0400` JAR snapshots inside `VerifiedWorkerCache`, reusing existing snapshots when content digests match.
   - **Spring Boot nested fat-JARs (`jar:nested:` / `BOOT-INF/lib/`):** Detect Spring Boot archives and extract **only** (a) the 5 trusted Mazewall runtime module JARs (`io.mazewall.platform`, `io.mazewall.enforcer`, `io.mazewall.portal.runtime`, `io.mazewall.portal.worker`, `kotlin.stdlib`) onto `--module-path`, and (b) guest JARs matched by an explicit caller allowlist or build-emitted `META-INF/mazewall/worker-deps.txt` onto `--guest-classpath`, pinned as `0400` files in `VerifiedWorkerCache`.
   - **Merged Shadow/Shade uber-JARs:** Fail fast with an actionable diagnostic explaining that merged uber-JARs collapse JPMS module boundaries and break the `--module-path` vs. `--guest-classpath` native-access trust split, with concrete remediation steps.
2. Eliminate the requirement for `-D...workerClasspath` boilerplate in IDE runs, Maven consumer tests, and Spring Boot packaging without adding framework dependencies to `:portals:runtime`.
3. Coordinate single-pass hashing and cache materialization with `issue-20261225-021607-200`.

**Security Invariants:**
- Never dump or forward the full host classpath or full `BOOT-INF/lib/` into `--guest-classpath`.
- Preserve strict `--module-path` (5 trusted named modules with `--enable-native-access=io.mazewall.platform,io.mazewall.enforcer`) vs. `--guest-classpath` (post-`TSYNC` `URLClassLoader`, zero native access) separation.
- Enforce `NOFOLLOW_LINKS`, `0700` cache dirs, `0400` materialized JARs, non-UPG `VerifiedWorkerCache.isTrustedAncestorChain`, and pinned `(dev, ino)` Landlock read-only grants; never grant Landlock access to mutable IDE build directories directly.
- Update `docs/architecture/portals.md` and `portals/runtime/api/runtime.api` (`./gradlew updateKotlinAbi`) in the same commit.

### Focused Verification Gate
- Run `./gradlew :portals:runtime:check :portals:worker:check :portals:runtime:integrationTest :portals:worker:integrationTest validateDocRefs validateBacklog` plus unit tests covering exploded dirs, synthetic `BOOT-INF/lib` extraction allowlists, symlink/TOCTOU rejections, and merged uber-JAR diagnostics.

---
<!-- id: issue-20261226-231433-802-add-zero-plumbing-portalclasspath-resolver-via-verifiedw  file: issue-20261226-231433-802-add-zero-plumbing-portalclasspath-resolver-via-verifiedw.md -->
