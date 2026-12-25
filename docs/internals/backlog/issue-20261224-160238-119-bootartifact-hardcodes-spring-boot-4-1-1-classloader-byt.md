---
title: "BootArtifact hardcodes Spring Boot 4.1.1 classloader bytecode SHA-256 pins"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/ffi/enforcer/internal/BootArtifact.kt"
target_symbols:
  - "BootArtifact"
open_questions: false
---

# [MEDIUM] BootArtifact hardcodes Spring Boot 4.1.1 classloader bytecode SHA-256 pins

**Context:** BootArtifact pins exact SHA-256 digests of Spring Boot 4.1.1 LaunchedClassLoader and JarUrlClassLoader, breaking PreparedOperationResources.resolve on Spring Boot 4.1.2+ patch updates and duplicating :sbob:core archive verification.

**Needed:** Replace hardcoded single-patch hashes with configurable/signed trust metadata or consolidate Boot fat-JAR verification under :sbob with a regression test.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer-Runtime-API (`:enforcer`)
- **Execution Phase:** Phase A (Immediate Parallel — `enforcer/src/main/kotlin/io/mazewall/ffi/enforcer/internal/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `BootArtifact.kt:10-13, 28` hardcodes SHA-256 digests of `LaunchedClassLoader.class` and `JarUrlClassLoader.class` from Spring Boot `4.1.1` only, failing closed on any `4.1.2+` patch release.
- `ImplementationArtifact.kt:69, 161` already hashes the entire outer executable Boot JAR into `implementationSha256` (verified against `OperationBinding.implementationSha256` in `PreparedOperationResources.kt:220`), while `BootArtifact.kt:23-39` verifies `AppClassLoader` origin, byte equality against outer JAR entries, and uncompressed `BOOT-INF/lib/*.jar` structure — making hardcoded upstream class hashes redundant.
- `BootArtifact.kt:100-227` also duplicates 128 LOC of PKWARE ZIP32 EOCD/Central/LFH parsing alongside `NestedZipTable.kt:21-221` (with `ISO_8859_1` vs `StrictUtf8` drift).

### Implementation Blueprint
1. Delete `loaderHashes` (`BootArtifact.kt:10-13, 28`) while preserving structural `AppClassLoader` origin, outer-JAR byte equality, and `BOOT-INF/` URL checks.
2. Unify outer + nested ZIP32 validation into a single strict `StrictZip32Validator` shared by `BootArtifact` and `NestedZipTable`.
3. Add a regression test verifying synthetic non-4.1.1 loader bytes inside a SHA-256-matched outer Boot JAR pass structural validation while modified/mismatched loader bytes fail closed.

### Focused Verification Gate
- Run `./gradlew :enforcer:test` and `git rm` this issue file in the resolving commit.

---
<!-- id: issue-20261224-160238-119-bootartifact-hardcodes-spring-boot-4-1-1-classloader-byt  file: issue-20261224-160238-119-bootartifact-hardcodes-spring-boot-4-1-1-classloader-byt.md -->
