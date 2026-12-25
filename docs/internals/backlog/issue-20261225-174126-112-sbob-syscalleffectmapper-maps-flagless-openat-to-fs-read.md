---
title: "sbob SyscallEffectMapper maps flagless openat to FS_READ instead of conservative READ+WRITE"
severity: "HIGH"
status: "open"
dependencies: []
component: "sbob"
target_files:
  - "sbob/core/src/main/kotlin/io/mazewall/sbob/core/internal/SyscallEffectMapper.kt"
target_symbols:
  - "SyscallEffectMapper"
open_questions: false
---

# [HIGH] sbob SyscallEffectMapper maps flagless openat to FS_READ instead of conservative READ+WRITE

**Context:** When open/openat/openat2 observations omit openFlagsEvidenceValue (e.g. from incomplete or non-flag-bearing profiles), SyscallEffectMapper defaults to JVM_EFFECT_FS_READ instead of conservatively mapping to {JVM_EFFECT_FS_READ, JVM_EFFECT_FS_WRITE_MUTATE}, risking misclassification of write opens as read-only.

**Needed:** Add a unit test for flagless open/openat/openat2 and fail closed to READ+WRITE when openFlagsEvidenceValue is null.

---
<!-- id: issue-20261225-174126-112-sbob-syscalleffectmapper-maps-flagless-openat-to-fs-read  file: issue-20261225-174126-112-sbob-syscalleffectmapper-maps-flagless-openat-to-fs-read.md -->
