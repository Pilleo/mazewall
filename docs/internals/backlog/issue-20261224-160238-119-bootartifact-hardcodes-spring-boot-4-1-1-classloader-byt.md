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

---
<!-- id: issue-20261224-160238-119-bootartifact-hardcodes-spring-boot-4-1-1-classloader-byt  file: issue-20261224-160238-119-bootartifact-hardcodes-spring-boot-4-1-1-classloader-byt.md -->
