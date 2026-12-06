---
title: "Document a host adapter for partial portal extraction"
severity: "LOW"
status: "resolved"
priority: medium
dependencies: []
component: "docs"
target_modules: []
target_files:
  - "docs/guides/portal-service-isolation.md"
target_symbols: []
open_questions: false
---

# 🟡 [Severity: LOW]: Document a host adapter for partial portal extraction

**Context:**
This is a guide-level host adapter, not a portal result type or a codegen change. A Kotlin `when` is exhaustive only for that adapter. The first Tika integration keeps a concrete wire DTO. The variants describe what the worker reported; a compromised worker can claim that extraction completed. This is not an M1 gate.

**Needed:**
1. Use a supported concrete wire DTO with explicit completion status and limit reason.
2. Validate status and reason on the host. Map valid responses to `Complete(document)` or `Partial(document, reason)`; reject unknown or inconsistent combinations before exposing an application result.
3. Show exhaustive Kotlin handling of both variants. Keep timeout, transport failure and cancellation separate from an intentionally partial extraction.

**Acceptance:**
- Complete and partial fixtures map to distinct host variants; an invalid status or inconsistent reason yields neither.
- A Kotlin `when` expression with only the `Complete` case does not compile without a fallback.
- No polymorphic wire support, codec change or independent claim of completeness.

## Verification (2026-12-04)

The usage guide presents a concrete Java wire record and a Kotlin host adapter
with exhaustive application handling. The exact snippets compiled on JDK 25
with Kotlin 2.3.20. The compiled adapter mapped complete and partial replies
and rejected four invalid status/reason combinations. The compiler rejected a
match that omitted the partial branch. The example treats transport failures
as invocation failures and distinguishes worker reports from host evidence.
