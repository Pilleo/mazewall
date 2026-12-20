---
title: "Enforce single-use LiveStackContext publication consumption after ADDFD reply"
severity: "MEDIUM"
status: "open"
dependencies: []
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/LiveTaskAuthorizer.kt"
target_symbols:
  - "LiveTaskAuthorizer.authorize"
open_questions: false
---

# [MEDIUM] Enforce single-use LiveStackContext publication consumption after ADDFD reply

**Context:** LiveStackContext copy/match_arguments are read-only and neither LiveTaskAuthorizer nor LiveTaskAdmission tracks consumed (invocation, publication) tokens per worker slot. While match_arguments already blocks mismatched path pointers/flags/mode, a second USER_NOTIF trap with identical arguments on the same LWP before ~InvocationScope clears publication would not be rejected as already consumed.

**Needed:** Track last consumed (invocation, publication) per LiveWorkerSlot after successful SECCOMP_IOCTL_NOTIF_ADDFD reply while preserving legitimate pre-reply EINTR syscall restarts, and add a focused unit/integration regression test.

---
<!-- id: issue-20261220-215843-172-enforce-single-use-livestackcontext-publication-consumpt  file: issue-20261220-215843-172-enforce-single-use-livestackcontext-publication-consumpt.md -->
