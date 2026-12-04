---
title: "Keep deferred portal research off the first integration"
severity: "LOW"
status: "resolved"
priority: low
dependencies: []
component: "docs"
target_modules: []
target_files:
  - "docs/internals/designs/portal/portal-developer-experience.md"
target_symbols: []
open_questions: false
---

# 🟡 [Severity: LOW]: Keep deferred portal research off the first integration

**Context:**
Revision 4 keeps these leads out of the first usable integration: arbitrary object identity and cycles, JDBC handles, shared memory, mandatory taint analysis, whole-program OPAL proofs, universal Jackson compatibility and multiple production codecs. Fuzzing can seed regressions. It cannot prove absence of faults. No coverage percentage is established.

This issue records that boundary. It does not implement any of the leads. A lead needs its own issue before code changes. The existing host-evidence issue remains one named predicate, not a general `Untrusted<T>` or `Trusted<T>` type.

**Needed:**
1. Point the portal design at this list and state that none of it is a prerequisite for the first finite JSON path.
2. Require a split issue, with its own contract and exit test, before implementation of any listed lead.
3. Do not add a taint qualifier, shared-memory buffer, graph-identity codec or second production codec here.

**Acceptance:**
- The design names the deferred leads and does not describe them as current guarantees.
- No prototype or dependency is added.

## Verification (2026-12-04)

The architecture overview scopes the first finite JSON integration and lists
the deferred leads. Each lead needs a receiver contract and a test for its
acceptance criteria before implementation. This change records the design boundary.
