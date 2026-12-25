---
title: "13-byte BigDecimal('1E+2147483647') worker reply bypasses PortalReplyBudget to trigger multi-GiB Host JVM OOM or CPU freeze"
severity: "HIGH"
status: "open"
dependencies: []
component: "portals"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/wire/PortalCodec.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/wire/PortalReplyBudget.kt"
target_symbols:
  - "PortalCodec,PortalReplyBudget"
open_questions: false
---

# [HIGH] 13-byte BigDecimal('1E+2147483647') worker reply bypasses PortalReplyBudget to trigger multi-GiB Host JVM OOM or CPU freeze

**Context:** PortalCodec.Reader.bigDecimal bounds only UTF-8 byte length (and widens to 8 MiB when replyMeter is null) without bounding scale() or precision(), allowing a 13-byte extreme-exponent BigDecimal to OOM or hang the trusted host on serialization/JDBC/arithmetic.

**Needed:** Cap BigDecimal wire string length to MAX_REPLY_DECIMAL_BYTES on both request and reply paths and reject parsed BigDecimal values outside bounded precision and scale envelopes.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Portals (`:portals:runtime` wire codec)
- **Execution Phase:** Phase A (Immediate Parallel — `portals/runtime/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `PortalCodec.kt:210-213`: `Reader.bigDecimal()` caps only UTF-8 string length (widening to 8 MiB when `replyMeter == null`) without checking `precision()` or `scale()`. A 13-byte worker reply `"1E+2147483647"` charges 369 bytes in `PortalReplyBudget` and OOMs/freezes the Host JVM when touched by `.toPlainString()`, Jackson, JDBC, or arithmetic.

### Implementation Blueprint
Cap `BigDecimal` wire string length to `MAX_REPLY_DECIMAL_BYTES` (`4_096`) on both request and reply paths, and enforce `bd.precision() <= 4_096` and `bd.scale() in -4_096..4_096` (throwing `PortalMalformedPayloadException` otherwise).

### Module Boundary & Parallel-Agent Guardrails
- Touch `portals/runtime/src/main/kotlin/io/mazewall/portal/wire/PortalCodec.kt` and codec unit tests.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :portals:runtime:test` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021605-178-13-byte-bigdecimal-1e-2147483647-worker-reply-bypasses-p  file: issue-20261225-021605-178-13-byte-bigdecimal-1e-2147483647-worker-reply-bypasses-p.md -->
