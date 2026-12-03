---
title: "Compare the portal codec with one schema backend"
severity: "LOW"
status: "deferred"
priority: medium
dependencies:
  - "issue-20261203-020602-122-inspect-micronaut-reuse-before-a-portal-codec-chan"
component: "docs"
target_modules: []
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalCodec.kt"
  - "docs/internals/designs/portal/local-service-isolation-design.md"
target_symbols:
  - "PortalCodec"
open_questions: true
---

# 🟡 [Severity: LOW]: Compare the portal codec with one schema backend

**Context:**
Revision 4 keeps the current codec as the baseline and allows comparison with one schema-driven backend. Standard Protobuf is a reference, not a security upgrade. Null versus absent, polymorphism, decimal precision and duplicate fields need explicit rules. This issue does not select or implement a replacement.

Not an M1 gate. Fory and Kryo stay reserves and are not the comparison backend.

**Needed:**
1. Compare the current codec with one pinned schema-driven decoder on aggregate budget enforcement, type and length checks, trusted-code size, dependency maintenance and audit ownership.
2. Record which reconstruction callbacks remain in the host for each path. A smaller parser does not prove construction is safe.
3. Do not add the dependency or change the wire format in this issue.

**Acceptance:**
- The note recommends retain, prototype later, or reject, and names the evidence for that recommendation.
- Unix-socket transport and capability validation stay unchanged.
