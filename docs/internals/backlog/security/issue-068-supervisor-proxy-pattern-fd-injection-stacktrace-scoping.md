---
title: Supervisor Proxy Pattern (FD Injection) & Stacktrace Scoping
severity: ENHANCEMENT
status: "deferred"
priority: low
dependencies: []
target_files:
- enforcer/src/main/kotlin/io/mazewall/enforcer/supervisor/SupervisorSessionHandler.kt
target_modules:
- :enforcer
component: enforcer
effort: medium
paperclip_issue_id: "870765f9-fc8c-48d3-a265-d46934522eda"
paperclip_identifier: "MAZ-1426"
---

# 🔵 [Severity: ENHANCEMENT]: Supervisor Proxy Pattern (FD Injection) & Stacktrace Scoping

**Target:** `docs/internals/designs/enforcer/supervisor-proxy-design.md`
**Context:** Thread-scoped network or file containment currently relies on static kernel rules (BPF/Landlock). These cannot provide context-aware authorization (e.g., "only allow this specific Java method to open a database connection") and are vulnerable to path traversal or TOCTTOU attacks if the sandbox needs to access dynamic files.
**Needed:** Implement a `USER_NOTIF` daemon that acts as an Authorization Proxy. The BPF filter handles fast-path I/O but punts rare, sensitive operations (like `execve` or connection pooling) to the proxy.
1.  **Stacktrace Scoping:** The proxy maps the trapped thread's OS TID to a JVM `Thread` and inspects `getStackTrace()` to authorize the call. This is protected from spoofing by `mazewall`'s Tier 1 `NO_EXEC` memory baseline.
2.  **FD Injection:** For file access, the proxy executes the open and injects the FD via `SECCOMP_IOCTL_NOTIF_ADDFD`.
3.  **Confused Deputy Mitigation:** The proxy must NEVER use string manipulation for path resolution. It must strictly use `openat2` with the `RESOLVE_BENEATH` flag to ensure the kernel physically blocks TOCTTOU symlink escapes.
For full architectural details, see `designs/enforcer/supervisor-proxy-design.md`.

## Deferral Reason & Unblock Path

**Reason:** FD injection (`SECCOMP_IOCTL_NOTIF_ADDFD`) and `openat2(..., RESOLVE_BENEATH)` are already implemented in `enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/` (`SupervisedOpen.kt`, `OpenRouteExecutor.kt`, `SupervisorSessionHandler.kt`), whereas production live stacktrace scoping stays gated behind B2–B6 activation (`issue-20261104-122636-957`, `issue-20261108-113622-885`, `issue-20261108-141254-842`, `issue-20261114-023757-094`) and active Tier-E work (`feat/tier-e-agent-operator`).

**Unblock Path:** Merge `feat/tier-e-agent-operator` (`477`/`781`/`840`), complete the B2–B6 security review and live kernel qualification, and lift production Live guards before closing.
