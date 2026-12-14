---
title: Unprivileged Pivot Root (Empty `tmpfs`)
severity: ENHANCEMENT
status: "deferred"
priority: low
dependencies: []
target_files:
- enforcer/src/main/kotlin/io/mazewall/enforcer/ContainedExecutors.kt
target_modules:
- :enforcer
component: enforcer
effort: medium
paperclip_issue_id: "3c9ea89c-de77-4ac5-b4c0-0848722f1f32"
paperclip_identifier: "MAZ-1425"
---

# 🔵 [Severity: ENHANCEMENT]: Unprivileged Pivot Root (Empty `tmpfs`)

**Context:** Landlock is excellent for thread-scoped restrictions, but it operates on the host's view of the filesystem. If an exploit finds a bypass in Landlock or uses a filesystem action Landlock doesn't handle yet, the host files are physically present in the mount namespace.
**Needed:** Inspired by `bubblewrap`, implement a process-wide Tier 1 initialization option that uses `unshare(CLONE_NEWUSER | CLONE_NEWNS)` at JVM startup (before background threads spawn) to `pivot_root` into a `tmpfs` bind-mount jail. This provides an absolute physical backstop to Landlock by ensuring only necessary host directories are physically present in the sandbox's mount namespace.

## Deferral Reason & Unblock Path

**Reason:** Depends on unprivileged user and mount namespaces (`CLONE_NEWUSER | CLONE_NEWNS`), which are restricted by default on Ubuntu 24.04+ AppArmor and hardened EKS/GKE nodes; Track 0–2 intentionally prioritizes zero-namespace Landlock + Seccomp containment (`MazewallProcess` & `:enforcer` presets).

**Unblock Path:** Schedule in Track 3–4 as an opt-in Tier 1 JVM startup hardening mode with explicit host-namespace capability detection, single-threaded pre-init assertions, and kernel integration tests.
