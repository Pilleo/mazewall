---
title: "Bind portal decoding to a receiver-owned directional contract"
severity: "MEDIUM"
status: "open"
priority: high
dependencies:
  - "issue-20261203-020601-841-record-the-portal-receiver-side-threat-contract"
  - "issue-20261203-020602-122-inspect-micronaut-reuse-before-a-portal-codec-chan"
component: "portal-codegen"
target_modules: []
target_files:
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/ResolvedPortalContract.kt"
target_symbols:
  - "ResolvedPortalContract"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Bind portal decoding to a receiver-owned directional contract

**Context:**
Revision 4 requires a usable local contract and codec seam before framework integration. CG03 owns wire schema fingerprinting, but does not choose or qualify host reconstruction.

**Needed:**
1. Extend the existing resolved model only as needed for the selected path. Bind method, direction and message kind to local schema, property ownership, allowed reconstruction operations and decode limits. Specify presence/null semantics and finite subtype tags only for shapes actually supported.
2. Select the codec and materializer at build time or trusted startup; validate the applicable class/configuration identities before enabling the protected operation. Wire values cannot select classes, codecs, members or callbacks. Unsupported or changed configurations fail closed.
3. Start with the current codec over the existing Unix-socket transport. Preserve correlation, worker generation, FD validation and ownership. Reuse [CG03](resolved/issue-20261103-095306-992-fingerprint-the-complete-versioned-portal-wire-sch.md) for wire identity rather than inventing a second schema fingerprint. Keep framework types out of core and avoid a public codec framework until a second backend is justified.

---

**Implementation checkpoint:** Generated stubs and worker dispatchers carry the
existing wire schema identity. The runtime compares the stub with its local
registration before acquiring a broker. The worker compares the dispatcher with
its local manifest before constructing services. Pre-annotation artifacts retain
their existing compatibility path. The protected parser still needs a qualified
directional property projection, constructor policy and configuration check.

**Framework-independent checkpoint:** Each resolved method now has a distinct
request and reply shape. The worker dispatcher validates capability count and
the entire request before constructing DTO arguments. Both generated caller
paths select reply decoding from the same reply shape. The existing schema
identity and transport bounds still apply. The framework-neutral tests cover
trailing request bytes, repeated DTO arguments, and nullable argument presence.
A protected parser still needs explicit property ownership and constructor
qualification. This checkpoint does not enable a framework reader.

<!-- id: issue-20261203-071022-117-bind-portal-decoding-to-a-receiver-owned-direction  file: issue-20261203-071022-117-bind-portal-decoding-to-a-receiver-owned-direction.md -->
