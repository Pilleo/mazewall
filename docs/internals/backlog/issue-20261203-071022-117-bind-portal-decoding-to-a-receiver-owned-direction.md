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

**Scope decision (2026-12-03):**
For a new protected parsing path, use the selected serializer's documented
field model, supported shapes and construction mechanisms. Keep MazeWall's
responsibility at the boundary. It selects and pins the supported configuration,
checks the route and direction, applies transport and decode bounds, and rejects
unsupported configurations. The application supplies authority from trusted
host state. A shape or reconstruction path unsupported by the selected
serializer is unsupported by MazeWall for that protected path.

**Needed:**
1. Bind method, direction and message kind to the selected serializer's supported
   inbound schema. Require an explicit distinction between transferred data and
   host-owned state. Follow [the inbound projection issue](issue-20261203-071022-754-qualify-the-inbound-property-projection-for-portal.md)
   for evidence from the selected backend.
2. Select the supported codec and construction mechanism at build time or trusted
   startup. Validate the applicable configuration before enabling protection.
   Keep the operation unavailable when compatibility or required reconstruction
   guarantees cannot be established from the backend's supported mechanisms.
3. Preserve the existing Unix-socket transport, correlation, worker generation,
   FD validation and ownership. Reuse [CG03](resolved/issue-20261103-095306-992-fingerprint-the-complete-versioned-portal-wire-sch.md)
   for wire identity. The current codec remains the compatibility baseline.
   Keep framework types out of core and defer HTTP interception.

---

**Implementation checkpoint:** Generated stubs and worker dispatchers carry the
existing wire schema identity. The runtime compares the stub with its local
registration before acquiring a broker. The worker compares the dispatcher with
its local manifest before constructing services. Pre-annotation artifacts retain
their existing compatibility path. A protected parser still needs evidence for the selected backend configuration.

**Framework-independent checkpoint:** Each resolved method now has a distinct
request and reply shape. The worker dispatcher validates capability count and
the entire request before constructing DTO arguments. Both generated caller
paths select reply decoding from the same reply shape. The existing schema
identity and transport bounds still apply. The framework-neutral tests cover
trailing request bytes, repeated DTO arguments, and nullable argument presence.
Property ownership and supported reconstruction remain prerequisites for
enabling a protected parser.

<!-- id: issue-20261203-071022-117-bind-portal-decoding-to-a-receiver-owned-direction  file: issue-20261203-071022-117-bind-portal-decoding-to-a-receiver-owned-direction.md -->
