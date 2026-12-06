---
title: "Bound portal reply decode memory and work"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "portal-runtime"
target_modules: []
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalCodec.kt"
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalCallAdmission.kt"
target_symbols:
  - "PortalCodec.Reader"
open_questions: false
---

# 🟡 [Severity: HIGH]: Bound portal reply decode memory and work

**Context:**
The existing aggregate collection count, frame limits and admission controls do not establish conservative host decode allocation and work bounds across concurrent replies.

**Needed:**
1. Trace frame limits, schema depth, collection counts, decoder/materializer allocations and existing admission. Retain the current aggregate element counter. Cover remaining gaps with conservative per-call charges for nodes, depth or a verified schema-depth bound, byte/string lengths, temporary storage and bounded work. Apply checked arithmetic and reject before the charged allocation.
2. Reserve concurrent receive/decode capacity through the existing admission owner before dispatch. Retire charges when owned buffers, temporary objects and materialization work are released on success, malformed replies, cancellation and failure. Document where result ownership transfers to the application and what caller-retained results the budget cannot bound.
3. Use regression controls for budget edges, concurrent admission and cleanup. Document how host headroom is measured separately; a conservative charge and a deadline are neither exact JVM memory measurements nor a means of stopping arbitrary host Java code.

**Resolution evidence**

- The [host reply accounting design](../../designs/portal/local-service-isolation-design.md#host-reply-accounting) describes the runtime and group ceilings, per-call charges, depth and decimal limits, and ownership transfer.
- `PortalReplyBudgetTest` verifies budget edges, overlapping reservations, malformed decode and interruption.
- `ProcessBrokerIntegrationTest` verifies that the reply reservation remains charged after worker checkout ends and returns when host materialization throws.

---
<!-- id: issue-20261203-071021-741-bound-portal-reply-decode-memory-and-work  file: issue-20261203-071021-741-bound-portal-reply-decode-memory-and-work.md -->
