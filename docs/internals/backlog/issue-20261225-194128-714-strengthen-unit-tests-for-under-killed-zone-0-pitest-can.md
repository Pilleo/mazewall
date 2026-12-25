---
title: "Strengthen unit tests for under-killed Zone 0 PITest candidates"
severity: "MEDIUM"
status: "open"
dependencies: []
open_questions: false
---

# [MEDIUM] Strengthen unit tests for under-killed Zone 0 PITest candidates

**Context:** During PR 2 PITest target curation (2026-12-25), three newly audited Zone 0 security classes scored below `50%` mutation kill and were deferred from module `targetClasses` so they do not dilute strict module floors:

| Module | Class | Line Coverage | Mutation Kill | Test Strength | Notes |
|---|---|---:|---:|---:|---|
| `:platform` | `io.mazewall.ffi.internal.LiveStackProtocolCodec` | `68%` (`252/370`) | `36%` (`77/215`) | `57%` (`77/136`) | Large protocol codec with uncovered/weakly asserted branches |
| `:enforcer` | `io.mazewall.seccomp.DaemonSecurityAttestation` | `19%` (`31/167`) | `23%` (`17/75`) | `89%` (`17/19`) | Majority of attestation code has zero unit-test coverage |
| `:sbob:core` | `io.mazewall.sbob.core.internal.UnsoundnessGuard` | `60%` (`89/149`) | `25%` (`18/73`) | `55%` (`18/33`) | Needs direct focused unit tests (not only indirect `SbobGenerator` runs) |

*(Note: `io.mazewall.ffi.LayoutValidator` measured `100%` line / `5%` mut `6/120` because it is a constant-assertion table already verified by `CAbiLayoutOracleTest`; it is intentionally excluded from PITest.)*

**Needed:** Add focused, fast unit tests covering failure/boundary branches for each class above until mutation kill exceeds `70%`, then add each class to its module's `pitest.targetClasses` and `targetTests` and tighten the module floor.

---
<!-- id: issue-20261225-194128-714-strengthen-unit-tests-for-under-killed-zone-0-pitest-can  file: issue-20261225-194128-714-strengthen-unit-tests-for-under-killed-zone-0-pitest-can.md -->
