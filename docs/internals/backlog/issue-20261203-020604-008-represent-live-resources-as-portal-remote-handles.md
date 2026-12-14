---
title: "Represent live resources as portal remote handles"
severity: "LOW"
status: "deferred"
priority: medium
dependencies:
  - "issue-20261203-020601-841-record-the-portal-receiver-side-threat-contract"
component: "portal-runtime"
target_modules:
  - ":portals:runtime"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/Capability.kt"
  - "docs/internals/designs/portal/local-service-isolation-design.md"
target_symbols:
  - "Capability"
open_questions: true
---

# 🟡 [Severity: LOW]: Represent live resources as portal remote handles

**Context:**
A JDBC connection, stream, socket or framework proxy belongs to the JVM that owns its driver and transaction state. Copying fields or passing a file descriptor does not move that state. A future handle would be broker-issued access, not transferred state. Passing such a value by the current DTO codec must fail contract analysis.

Not an M1 gate and not a JDBC implementation. Inbound `Capability.ReadFd` remains the existing file grant and is not a general remote object handle.

**Needed:**
1. Specify a handle identity issued by the broker and bound to worker generation, resource type and permitted operations. A worker-supplied name or integer is not that identity.
2. Define rejection for cross-worker use, expiry, close and restart. Do not retry a non-idempotent operation after an unknown completion.
3. Leave implementation, quotas and JDBC mapping to a later split issue. This issue records the contract and the current rejection of live resource DTOs.

**Acceptance:**
- The design says a handle is access, not serialized state, and names the operations that are absent.
- No connection, stream or socket type becomes a portal DTO.

## Deferral Reason & Unblock Path

**Reason:** Portal post-M1 hardening, batching/codec performance, and framework pilot items (note: `619` is partially superseded for root-launcher deployments by resolved `#197`, and `457` already tests current `PortalCodec` equivalence while waiting on `#684`) are deferred to Track 3–4 while Track 0–2 prioritizes `:enforcer`, `MazewallProcess`, Spring AI, and `:profiler` stability.

**Unblock Path:** Resume in Track 3–4 after Track 0–2 ships, following dependency order (`#291` -> `#201` -> `#452`, `#684` -> `#457`, `#388` -> `#106`, and delegated cgroup v2 host setup for `#932`/`#158`).
