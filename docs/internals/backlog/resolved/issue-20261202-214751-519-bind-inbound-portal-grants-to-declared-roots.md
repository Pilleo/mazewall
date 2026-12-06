---
title: "Bind inbound portal grants to declared roots"
severity: "MEDIUM"
status: "resolved"
priority: medium
dependencies: []
component: "portal-runtime"
target_modules:
  - ":portals:runtime"
  - ":portals:codegen"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/Capability.kt"
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalGrantRoots.kt"
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalRuntime.kt"
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/ProcessBroker.kt"
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/BoundaryTypes.kt"
  - "docs/guides/portal-service-isolation.md"
target_symbols:
  - "Capability.ReadFd"
  - "PortalGrantRootId"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Bind inbound portal grants to declared roots

**Context:**
`Capability.ReadFd` is an owned descriptor. `PortalRuntime.openReadOnly` takes a service id and a `PortalGrantRootId`, but the returned value does not remember the root, and any method that accepts `ReadFd` can receive it. Grant roots are runtime-global. A `ReadCapability<Compartment>` marker is the wrong key: generics do not survive IPC, a cast forges the marker, and a compartment is coarser than a root. Two services in one group still share a JVM. A typed grant does not create memory isolation, freeze file contents, or enforce Linux permissions.

Not an M1 gate. The broker must still check grant identity and the permitted recipient before send.

**Needed:**
1. Declare allowed root-to-recipient mappings in trusted host configuration. The broker mints an owned grant carrying the issuing runtime, configured root and authorized recipient. Use the resolved service identity and operation or parameter binding where the restriction is that narrow. Preserve the provenance when duplicating the FD.
2. Generate host-side types for the expected grant and check provenance against the actual destination at the broker before descriptor transfer. Cover every path to a restricted operation, including legacy callers; an unscoped grant cannot satisfy a scoped slot. Keep the worker-side ownership and transfer contract.
3. Document that duplication shares the file offset and live contents. Require separate worker processes when services must be isolated from one another's grants.

**Acceptance:**
- Wrong-root, wrong-recipient, foreign-runtime and unscoped grants fail before transfer, including when submitted through an unchecked or legacy call. Rejection preserves caller ownership and retires any invocation-owned duplicates.
- A matching grant works after duplication; a Java or Kotlin typed call with the wrong grant type fails to compile.
- No claim that the type parameter isolates services that share a worker process.

## Resolution

- Scoped root configuration authorizes minting per service. The owning descriptor and any submit-time duplicate carry the issuing runtime, root, and recipient.
- Generated operations use a distinct typed grant for each declared root. Both synchronous and queued calls check the concrete service, wire method, and roots before descriptor transfer.
- JDK 25 tests cover compile-time rejection in Java and Kotlin, provenance through descriptor duplication, and matching and rejected calls across a real worker using staged Maven artifacts. The published fixture also verifies caller ownership and worker retirement.
