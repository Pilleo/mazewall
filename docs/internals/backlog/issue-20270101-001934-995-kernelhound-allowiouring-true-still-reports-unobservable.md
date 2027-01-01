---
title: "KernelHound allowIoUring(true) still reports UNOBSERVABLE_FILE_BACKED_MMAP on anon_inode:[io_uring]"
severity: "LOW"
status: "open"
dependencies: []
component: "kernelhound"
target_files:
  - "kernelhound/src/main/kotlin/dev/mazewall/kernelhound/internal/testing/BlindSpotRules.kt"
  - "kernelhound/src/main/kotlin/dev/mazewall/kernelhound/api/IoBoundarySpec.kt"
target_symbols:
  - "BlindSpotRules.isExemptMmap"
open_questions: false
---

# [LOW] KernelHound allowIoUring(true) still reports UNOBSERVABLE_FILE_BACKED_MMAP on anon_inode:[io_uring]

**Context:** Discovered during Tier 6 OSS bug hunt (Netty 4.2.22.Final IoUringIoHandler, T6-5B). Running with allowIoUring(true) and default allowFileBackedMmap(false) still emits 4 UNOBSERVABLE_FILE_BACKED_MMAP violations on path=anon_inode:[io_uring] from Netty's ring-buffer mmap(2) calls.

**Needed:** Add a unit/kernel test covering the chosen allowIoUring(true) + mmap policy.

---
<!-- id: issue-20270101-001934-995-kernelhound-allowiouring-true-still-reports-unobservable  file: issue-20270101-001934-995-kernelhound-allowiouring-true-still-reports-unobservable.md -->
