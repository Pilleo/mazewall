---
title: "Add BigBuffer PortalBlob, hardened PortalReplacementMachine, pre-release worker quarantine, push death listeners, and :portals:testing harness"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "portals"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalBlob.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/internal/PortalBrokerCallMachine.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/internal/PortalReplacementMachine.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/ProcessBroker.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/PortalRuntime.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/spi/schema/BoundaryTypes.kt"
target_symbols:
  - "PortalBlob,PortalBrokerCallMachine,PortalReplacementMachine,ProcessBroker,ProcessBrokerMultiplexer,SlotDestroyer,PortalRuntime,IsolatedPortal"
open_questions: false
---

# [MEDIUM] Add BigBuffer PortalBlob, hardened PortalReplacementMachine, pre-release worker quarantine, push death listeners, and :portals:testing harness

**Context:** As documented in [2026-12-26-portals-crossprocess-review.md](../../plans/2026-12-26-portals-crossprocess-review.md) (Sections 1.5, 3.2–3.5, 4.4, 4.7, 5.3, and Recommendation 4), five targeted transport, resilience, and testability upgrades close measured latency regressions, crash-loop/tenant-DoS gaps, post-decode worker poisoning, poll-only death detection, and ~1 s unit-test startup costs:

1. Warm `portal_isolate_blob` at 64 KiB (`1,677 us` p50) is 1.7x slower than `portal_isolate_copy` (`985 us` p50) due to per-call `memfd_create`/`F_ADD_SEALS`/`SCM_RIGHTS`/`mmap` overhead, and `PortalBlob` fails under `CrossPlatformDevOnly` (which lacks `SCM_RIGHTS`).
2. `PortalReplacementMachine` retries crash loops with 0 ms delay, lacks a `HalfOpen` probe after cooldown, and mixes startup boot crashes with post-`READY` per-call/per-tenant crashes on `STATELESS` pools.
3. Host-side semantic validation failures currently leave a compromised `STATELESS` worker alive in the pool because `PortalBrokerCallMachine` (`ReplyValidated -> ReleaseWorker`) and `ProcessBrokerMultiplexer` release the slot before returning to the caller.
4. `PortalRuntime.health()` is poll-only; idle worker crashes/OOMs are unseen until the next call.
5. Unit tests either skip real `PortalCodec`/`BoundaryTypes`/`PortalReplyBudget`/`PortalDeclaredExceptionMapper` paths or pay ~1 s child JVM startup per test.

**Acceptance Criteria:**
1. **`BigBuffer` dual-mode `PortalBlob`:** Add a 1-byte wire mode tag to `Kind.Blob` matching `@PortalInputSnapshotAdapter` (`0` = inline bytes inside coalesced `writev` when `size <= 256 KiB` or under `CrossPlatformDevOnly`; `1` = sealed `memfd` via `SCM_RIGHTS` above threshold). Verify 64 KiB latency matches or beats `portal_isolate_copy` while retaining zero-copy sealed `memfd` for `>= 1 MiB` payloads.
2. **Hardened `PortalReplacementMachine`:** Add bounded exponential backoff with jitter (`initialBackoff`, `maxBackoff`) on consecutive failures, a `HalfOpen` single-probe state after cooldown before restoring full pool spawning, and separation of startup boot crashes from post-`READY` per-call / per-tenant crashes so a single poison-pill tenant cannot exhaust cooldown for healthy tenants on a `STATELESS` pool.
3. **Pre-release semantic worker quarantine (`PortalProtocolViolation.report`):** Provide `PortalProtocolViolation.report(reason)` backed by `ScopedValue` carrying `(slot, workerEpoch)` to retire a compromised worker with `SlotRetirementReason.PROTOCOL_VIOLATION` and increment `protocolViolationCount` (counted against `PortalRestartBudget`). Wire an explicit broker-owned decode/validation hook and active `CallbackYield` scope so quarantine executes **before** `ReleaseWorker` (`PortalBrokerCallMachine.kt:125`).
4. **Push death listeners (`registerDeathListener`):** Expose `AutoCloseable registerDeathListener(Consumer<PortalDeathEvent>)` on `PortalRuntime`, `IsolatedPortal`, and `PortalHandles.onDeath`, fed from broker reader-thread EOF / `SlotDestroyer` onto a bounded notification executor off the `PortalIo` thread.
5. **Separate `:portals:testing` loopback harness:** Add a dedicated test-only module/artifact (never bundled in `:portals:runtime` or exposed as a `PortalContainmentPolicy`) running real generated stubs + `PortalCodec` + `PortalReplyBudget` + `PortalDeclaredExceptionMapper` + `PortalHandlePin` over an in-memory frame queue to an isolated child `URLClassLoader`, with fault injection (`UNKNOWN_COMPLETION`, crash, `PortalMalformedPayloadException`, `STATE_LOST`, callback re-entrancy).

**Security Invariants:**
- Never introduce persistent mutable shared-memory slabs (`sandbox2::Buffer` / `DataPipe`); `PortalBlob` `mode = 1` must continue sealing `F_SEAL_WRITE` before any read/map.
- Semantic quarantine must execute strictly **before** `ReleaseWorker` so no concurrent `STATELESS` caller can race to acquire a flagged worker; never silently ignore a `report()` call outside an active broker verification/callback frame (fail closed).
- Do **not** add an untrusted wire `PortalKind.Epitaph`; death events must be exclusively broker-authoritative (`SlotRetirementReason`, exit code, signal, cgroup `oom_kill`).
- `:portals:testing` must never be reachable as a production fallback inside `:portals:runtime`.
- Update `docs/architecture/portals.md`, `docs/architecture/atlas.md` (`./gradlew updateArchitectureAtlas` if a new module is added), and `*/api/*.api` (`./gradlew updateKotlinAbi`) in the same commit.

### Focused Verification Gate
- Run `./gradlew :portals:runtime:check :portals:codegen:check :portals:worker:check :portals:runtime:integrationTest :portals:worker:integrationTest validateDocRefs validateBacklog` (plus `:portals:testing:check` once added).

---
<!-- id: issue-20261226-231433-670-add-bigbuffer-portalblob-hardened-portalreplacementmachi  file: issue-20261226-231433-670-add-bigbuffer-portalblob-hardened-portalreplacementmachi.md -->
