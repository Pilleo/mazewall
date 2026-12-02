---
title: "Fail the build on prohibited host portal calls"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-codegen"
target_modules:
  - ":portals:codegen"
target_files:
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/PortalCodegenPlugin.kt"
  - "docs/internals/designs/portal/portal-developer-experience.md"
  - "docs/guides/portal-service-isolation.md"
target_symbols:
  - "PortalCodegenPlugin"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Fail the build on prohibited host portal calls

**Context:**
Moving Jackson, Tika or a decoder into a worker does not stop a later host call to the same API. The application still compiles. An optional bytecode check can catch ordinary direct calls. It is not a reachability or taint proof. Reflection, method handles, invokedynamic, JNI, agents and code loaded later are outside it. A check that passes over those paths must say so. Silent success is a false guarantee.

`PortalCheckTask` validates the worker bundle and returns immediately when no service IDs are configured. Do not extend it or make this scan a dependency of `portalCheck`. Scan host classes only. The worker artifact is supposed to call the relocated API. A global ban on a method such as `ObjectMapper.readValue` is too coarse: host configuration and diagnostics use the same types. Exceptions are explicit packages or methods, not an implied allow for every transitive caller. Database, signing and similar rows are not enforceable as class bans. Configure concrete methods. This is not an M1 gate and does not add a second policy language.

**Needed:**
1. Where a dependency is worker-only, first keep it off the host compile classpath. Use the bytecode rule for APIs that remain available to host sources.
2. Add a separate opt-in task, `portalHostCallCheck`. Do not register it on `portalCheck` or `build` unless the application enables it. Match direct invocation instructions in declared host class outputs by JVM owner, method name and descriptor. Leave worker outputs out of the scan, and make any host exceptions explicit.
3. Report the caller, matched target and approved portal entry. State which class outputs and invocation forms the task covers, including that it matches the symbolic target and does not resolve dynamic dispatch or indirect calls.

**Acceptance:**
- Java and Kotlin fixture host calls to a configured method fail `portalHostCallCheck`. The same call in worker output, a different unlisted overload and an explicitly excepted host call pass.
- Leaving the task disabled leaves `portalCheck` and current builds unchanged.
- The guide shows how to enable `portalHostCallCheck` in CI and distinguishes it from `portalCheck` and from compile-classpath separation.

**Resolution evidence**

- The opt-in `portalHostCallCheck` scans main host class output for exact JVM invocation symbols and reports each caller, target and intended Portal entry.
- JDK 25 TestKit verifies Java and Kotlin violations, an allowed overload, a caller exception and unchanged worker behavior. Opting out schedules no host scan, and the guide defines the direct-invocation scope.
