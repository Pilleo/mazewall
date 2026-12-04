---
title: "Secure Portal IPC"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "portal-runtime"
target_modules: []
target_files: []
target_symbols: []
open_questions: false
---

# 🟡 [Severity: HIGH]: Secure Portal IPC

**Context:**
Treat every worker response as malicious; validate message lengths, framing, complete decoding, schema identity, capabilities, and allowed output semantics before acting on it. (Java4Shell-roadmap P0 #6)

**Needed:**
1. Enumerate the Portal RPC/IPC trust boundary and define validation rules.
2. Implement the response validator at the broker ingest side.
3. Add negative tests for malformed, oversized, or ambiguous responses.
4. Wire validation failures into required strict failure handling.
5. Run owning focused checks and the project completion gate.

## Verification (2026-12-04)

The design records the receiver-owned frame, descriptor, decode and application
checks. The frame regression exercises both response and error descriptor
counts through the receive parser. Focused codec, frame, reply-budget and
configured-transport tests passed on JDK 25. Real-worker malformed-reply tests
verified delivery failure, physical worker retirement and no replay, including
terminal state loss for a singleton.

---
<!-- id: issue-20261120-170313-809-secure-portal-ipc  file: issue-20261120-170313-809-secure-portal-ipc.md -->
