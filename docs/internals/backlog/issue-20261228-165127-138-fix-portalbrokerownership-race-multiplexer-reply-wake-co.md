---
title: "Fix PortalBrokerOwnership race, multiplexer reply wake, config/options ABI, codegen fixture, and DocumentParserServer leak"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "portals"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/internal/PortalBrokerOwnership.kt"
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/internal/ProcessBrokerMultiplexer.kt"
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/wire/PortalReplyBudget.kt"
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalRuntimeConfig.kt"
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalRuntimeOptions.kt"
  - "portals/codegen/src/test/kotlin/io/mazewall/portal/codegen/PortalCodegenFunctionalTest.kt"
  - "demos/portal-document-parser/src/main/java/demo/portal/parser/DocumentParserServer.java"
target_symbols:
  - "retireGroup"
  - "markCallerFinished"
  - "PortalRuntimeConfig"
  - "PortalRuntimeOptions"
open_questions: false
---

# [MEDIUM] Fix PortalBrokerOwnership race, multiplexer reply wake, config/options ABI, codegen fixture, and DocumentParserServer leak

**Context:** Wave 5 audits (#417 item 9, #418 item 2, #419 items 3-5) found five scoped issues in :portals and demos/portal-document-parser: (1) PortalBrokerOwnership.retireGroup (lines 79-106, 130-145) leaves ownershipState == Open while closing entry.resource; concurrent create() completes entry.ready with the already-closed broker. (2) ProcessBrokerMultiplexer.InFlightCall.markCallerFinished() (lines 452-479) sets callerFinished = true without setting aborted = true, leaving SlotMultiplexer.readLoop stalled in PortalReplyBudget.ReplyLease.acquire (lines 108-122) until deadline expiry. (3) PortalRuntimeConfig.kt:16-50 retains 3 overlapping pre-1.0 constructors with required launchProfiles placed after 6 defaulted params; PortalRuntimeOptions.kt:4-71 is a public data class with @JvmOverloads + withLogSink + defaults() + Builder (redundant construction APIs; runtime.api:970-974). (4) PortalCodegenFunctionalTest.kt packs 954 LOC into 5 @Test methods due to inline 411-LOC and 272-LOC fixture builders. (5) DocumentParserServer.java:93-100 leaks portal and executor if portal.warmUp() or HttpServer.create(...) throws.

**Needed:** Verify with ./gradlew :portals:runtime:test :portals:runtime:apiCheck :portals:codegen:test --tests io.mazewall.portal.codegen.PortalCodegenFunctionalTest :demos:portal-document-parser:test --tests demo.portal.parser.DocumentParserDemoTest.

---
<!-- id: issue-20261228-165127-138-fix-portalbrokerownership-race-multiplexer-reply-wake-co  file: issue-20261228-165127-138-fix-portalbrokerownership-race-multiplexer-reply-wake-co.md -->
