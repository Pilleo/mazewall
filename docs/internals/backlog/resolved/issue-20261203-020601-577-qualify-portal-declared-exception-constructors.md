---
title: "Qualify portal declared-exception constructors"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-runtime"
target_modules:
  - ":portals:runtime"
  - ":portals:codegen"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalDeclaredExceptionMapper.kt"
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/PortalStubGenerator.kt"
target_symbols:
  - "PortalDeclaredExceptionMapper"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Qualify portal declared-exception constructors

**Context:**
`PortalDeclaredExceptionMapper` already selects from the host-generated allow-list. It does not load a class named by the worker and does not deserialize a remote throwable. It still invokes a public message constructor or a public no-argument constructor. Those constructors run in the host with a worker-controlled message. Fatal construction failures are already preserved by the resolved exception issue; that does not make an ordinary constructor safe.

Not an M1 gate. Do not accept a worker-selected exception type.

**Needed:**
1. Add a fixture whose declared exception constructor observes the worker message or performs an application call.
2. Either reject that constructor during generation, or stop invoking it and return the existing bounded `PortalRemoteCallException` envelope. A qualified constructor must be an explicit reviewed operation, not every public `String` constructor.
3. Keep structural failure, parser rejection, worker failure and unknown completion distinct. Do not replay the call.

**Acceptance:**
- An unreviewed message constructor is not invoked. The worker still cannot name an undeclared class.
- A reviewed no-effect constructor, if retained, receives only the bounded message and cannot select another type.
- No new remote throwable serialization is added.

**Resolution evidence**

New synchronous stubs and typed operations propagate the bounded remote-error envelope. A generator regression checks that both paths omit application exception reconstruction. Previously compiled stubs retain their binary entry points.
