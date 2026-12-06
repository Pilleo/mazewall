---
title: "Record the portal receiver-side threat contract"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "docs"
target_modules: []
target_files:
  - "docs/internals/designs/portal/local-service-isolation-design.md"
  - "docs/guides/portal-service-isolation.md"
target_symbols: []
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Record the portal receiver-side threat contract

**Context:**
Revision 4 of the portal research record treats every response byte, tag, length and reported error as attacker-controlled. Kernel confinement does not interpret Java object semantics. A structurally valid reply is not evidence that the configured parser ran or that the result came from the original input. The current design describes transport and DTO shape, but it does not state this receiver contract in one place.

Not an M1 gate and not an implementation change. The existing aggregate element budget remains a collection bound, not an allocation or fidelity proof.

**Needed:**
1. Record four separate properties: transport correlation, structural limits, locally selected reconstruction, and independent business authorization.
2. State the non-goals: no proof of parser fidelity, no cross-request confidentiality for an ordinary shared pool, and no claim that a byte cap proves host allocation or execution time.
3. State that ignored, derived and authority-bearing fields are not imported from a worker. Roles, credentials and grants come from trusted host context. Link the existing passive-record issue rather than duplicating it.

**Acceptance:**
- The design and guide use those terms and do not describe a valid reply as trusted output.
- No codec, annotation or runtime behavior changes in this issue.

**Resolution evidence**

The [Portal design](../../designs/portal-design.md#receiver-side-trust-contract) and [public guide](../../../guides/portal-service-isolation.md#trusting-a-worker-reply) now state the receiver contract and its limits.
