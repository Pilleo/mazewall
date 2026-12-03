---
title: "Add a standalone portal reconstruction harness"
severity: "MEDIUM"
status: "deferred"
priority: medium
dependencies:
  - "issue-20261203-020601-841-record-the-portal-receiver-side-threat-contract"
  - "issue-20261203-020601-299-defer-portal-map-key-construction-until-frame-exha"
  - "issue-20261203-020601-577-qualify-portal-declared-exception-constructors"
  - "issue-20261203-020602-122-inspect-micronaut-reuse-before-a-portal-codec-chan"
  - "issue-20261203-020602-697-classify-a-pinned-micronaut-json-body-corpus"
  - "issue-20261203-071021-741-bound-portal-reply-decode-memory-and-work"
  - "issue-20261203-071022-117-bind-portal-decoding-to-a-receiver-owned-direction"
component: "portal-codegen"
target_modules:
  - ":portals:codegen"
target_files:
  - "portals/codegen/src/test/kotlin/io/mazewall/portal/codegen/PortalCodegenFunctionalTest.kt"
  - "docs/internals/designs/portal/local-service-isolation-design.md"
target_symbols:
  - "BoundaryTypes"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Add a standalone portal reconstruction harness

**Context:**
Honest-worker equivalence and hostile reconstruction are different tests. A valid forged value can pass the structural test and still be untrusted business input. The harness is a standalone JVM test, not a full sandbox deployment and not a proof that fuzzing found every fault.

Not an M1 gate. It waits for the threat contract and the reuse inspection. The current codec remains the baseline until a candidate is selected.

**Needed:**
1. Cover the corpus-derived records, beans, nulls, defaults, generics and nested values that the inspection accepts. Compare observable honest behavior with the configured parser.
2. Separately feed a compromised reply: malformed trailing bytes, wrong schema, excessive collections, unexpected subtype and fabricated authority. The host fails closed inside the declared budgets.
3. Instrument host initialization, constructors, setters, equality/hash and other approved hooks. Report the calls that occur. Keep a reproducible regression corpus; consider bounded coverage-guided fuzzing as a follow-up to the deterministic harness. Do not treat a green hostile test as parser fidelity.

**Acceptance:**
- Honest and hostile results are separate assertions. A structurally valid forged field does not become a trusted value.
- Unsupported shapes fail closed instead of falling back to local parsing.
- No coverage percentage or performance threshold is invented.

**Implementation checkpoint (2026-12-03):** The [standalone JDK 25 fixture](../../../tests/consumers/portal-reconstruction/README.md)
runs one finite `Person` case directly with pinned Micronaut Serde and through
the generated Portal client and packaged, confined worker. Both paths agree on
omitted and explicit age and the exact serializer error type for an invalid
age. The worker reports parser rejection as completed, accepts a subsequent
request, and exits on close. The host excludes Micronaut and the guest
implementation. An oversized body fails before dispatch. The existing
lower-level tests retain the trailing-byte and collection-bound controls.

The broader supported corpus, its property ownership evidence, and protected
parser configuration qualification remain open. The checkpoint uses an
explicit Portal method and leaves HTTP interception deferred.
