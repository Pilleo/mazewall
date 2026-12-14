---
title: "Restrict portal reconstruction to passive Java records"
severity: "MEDIUM"
status: "deferred"
priority: medium
dependencies: []
component: "portal-codegen"
target_modules:
  - ":portals:codegen"
target_files:
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/BoundaryTypes.kt"
  - "docs/internals/designs/portal/local-service-isolation-design.md"
  - "docs/internals/designs/portal/portal-developer-experience.md"
target_symbols:
  - "BoundaryTypes"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Restrict portal reconstruction to passive Java records

**Context:**
`BoundaryTypes` checks shape, constructors and accessors. It does not execute them and does not prove them free of side effects. Host reconstruction of a worker-supplied value still runs with host privileges. A compact constructor that calls `audit`, `URL`, `File` or a logger is accepted today if the shape is legal. CG02 already records that constructors remain trusted application code.

**Scope decision (2026-12-03):**
The proposed MazeWall-specific bytecode analyzer is out of scope. The existing
structural DTO path treats application constructors as trusted code. A future
protected path must use the selected serializer's documented construction model
and establish the required behavior through supported mechanisms. A path that
cannot supply the required guarantee remains unsupported. See
[the directional contract](resolved/issue-20261203-071022-117-bind-portal-decoding-to-a-receiver-owned-direction.md)
and [the inbound property projection](resolved/issue-20261203-071022-754-qualify-the-inbound-property-projection-for-portal.md).

**Needed:**
Keep this item deferred. If the selected serializer documents a supported
construction path, verify it through the directional contract and inbound
property projection issues.

## Deferral Reason & Unblock Path

**Reason:** Portal post-M1 hardening, batching/codec performance, and framework pilot items (note: `619` is partially superseded for root-launcher deployments by resolved `#197`, and `457` already tests current `PortalCodec` equivalence while waiting on `#684`) are deferred to Track 3–4 while Track 0–2 prioritizes `:enforcer`, `MazewallProcess`, Spring AI, and `:profiler` stability.

**Unblock Path:** Resume in Track 3–4 after Track 0–2 ships, following dependency order (`#291` -> `#201` -> `#452`, `#684` -> `#457`, `#388` -> `#106`, and delegated cgroup v2 host setup for `#932`/`#158`).
