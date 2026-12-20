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

**Needed:** Track last consumed `(invocation, publication)` in `:enforcer` (`LiveWorkerSlot`), **not** via a native write/consume mutation in `live_stack_context.cpp` (preserving SWSR lock-free ownership and keeping replay authority in supervisor memory):
- Reject immediately (`EPERM`) if `publication <= lastConsumedPublication` or another `notif.id` is `IN_FLIGHT` for that worker LWP.
- Commit atomically using `SECCOMP_ADDFD_FLAG_SEND` (never split `ADDFD` + `NOTIF_SEND`):
  - On `ioctl == 0`: advance `lastConsumedPublication = publication`, clear `IN_FLIGHT`, and close the supervisor local FD copy.
  - On `ioctl == -ENOENT`: close the supervisor local FD and clear `IN_FLIGHT` **without** advancing `lastConsumedPublication`, preserving legitimate kernel `-ERESTARTSYS` and OpenJDK `RESTARTABLE` `EINTR` loops.
- Add a focused unit/integration regression test covering replay denial and `ENOENT` retry preservation.

---
<!-- id: issue-20261220-215843-172-enforce-single-use-livestackcontext-publication-consumpt  file: issue-20261220-215843-172-enforce-single-use-livestackcontext-publication-consumpt.md -->
