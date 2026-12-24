---
title: "LiveStackScoping and SecureExec hardcode AMD64 syscall numbers and private JDK hooks"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/ffi/enforcer/internal/OwnedStackScopingBootstrap.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SupervisorNotificationMachine.kt"
target_symbols:
  - "OwnedStackScopingBootstrap"
  - "SupervisorNotificationMachine"
open_questions: false
---

# [HIGH] LiveStackScoping and SecureExec hardcode AMD64 syscall numbers and private JDK hooks

**Context:** OwnedStackScopingBootstrap hardcodes CHECKED_OPEN_ROUTE = 2 (Arch.AMD64.open) and CHECKED_OPENAT_ROUTE = 257 (Arch.AMD64.openat) and hooks private sun.nio.fs.UnixNativeDispatcher.open0/openat0; SupervisorNotificationMachine.planExecRewrite rejects non-x86_64. Dead on arrival on aarch64.

**Needed:** Replace hardcoded syscall numbers with Arch lookup or gate/retire LiveStackScoping and dead SecureExec paths cleanly with an aarch64 unit regression test.

---
<!-- id: issue-20261224-160238-767-livestackscoping-and-secureexec-hardcode-amd64-syscall-n  file: issue-20261224-160238-767-livestackscoping-and-secureexec-hardcode-amd64-syscall-n.md -->
