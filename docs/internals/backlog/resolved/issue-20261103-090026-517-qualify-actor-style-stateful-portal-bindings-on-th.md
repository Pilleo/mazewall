---
title: "Qualify actor-style stateful Portal bindings on the existing queue"
severity: "MEDIUM"
status: "resolved"
priority: medium
dependencies:
  - "issue-20261103-085927-123-compare-warm-portal-calls-with-executor-and-persis"
  - "issue-20261103-090025-757-generate-typed-portal-operations-with-bounded-subm"
  - "issue-20261103-090026-112-add-explicit-portal-warm-up-through-existing-group"
component: "portal-runtime"
target_modules:
  - ":portals:runtime"
  - ":portals:worker"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalStatefulInvocationGate.kt"
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalOperationOwner.kt"
  - "portals/runtime/src/test/kotlin/io/mazewall/portal/PreparedPortalOperationTest.kt"
  - "portals/runtime/src/test/kotlin/io/mazewall/portal/PortalServiceRegistryTest.kt"
  - "portals/runtime/src/test/kotlin/io/mazewall/portal/PortalRuntimeTest.kt"
  - "portals/runtime/src/integrationTest/kotlin/io/mazewall/portal/PortalStatefulQueueIntegrationTest.kt"
  - "portals/runtime/src/integrationTest/kotlin/io/mazewall/portal/OwnedEchoWorkerFixture.kt"
  - "portals/worker/src/test/kotlin/io/mazewall/portal/worker/PortalWorkerServiceRegistryTest.kt"
  - "tests/consumers/portal-plugin"
  - "benchmarks/portal-comparison"
  - "docs/guides/portal-service-isolation.md"
target_symbols:
  - "PortalStatefulInvocationGate"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Qualify actor-style stateful Portal bindings on the existing queue

**Context:**
Portal developer-experience plan P07: expose predictable state affinity and serialized prepared submissions using the existing singleton broker queue; preserve legacy synchronous overlap rejection and terminal state loss.

**Needed:**
1. Qualify generated bindings against the existing singleton process and prepared dispatch queue, fixing only regression-demonstrated gaps in those owners.
2. Add a worker-local cached dictionary/counter example and a combined parse/validate/summarize method that keeps intermediate state inside the worker.
3. Document group sharing, synchronous/prepared interaction and explicit recovery after terminal state loss; compare initialization and steady-state locality separately.

**Plan and dependencies:**
- [Implementation plan P07](../../../superpowers/plans/2026-11-03-portal-developer-experience.md) and [state/locality contract](../../designs/portal/portal-developer-experience.md#5-warm-up-placement-and-state-locality).
- Requires P03 bindings and P05 warm-up; P01 owns the comparison extended by this issue.

**Acceptance:**
- A single submitter queues three counter calls without waiting and gets 1, 2, 3 from one PID/construction. Queue order is enqueue order; racing submitters have no extra ordering guarantee.
- Same-group services/bindings share their queue and worker-local collaborator; independent groups have distinct processes. Incompatible artifact/profile/mode membership rejects.
- Completed business errors preserve state. Unknown completion, crash or active cancellation lose it terminally; queued calls then have no guest entry and no automatic replacement/replay.
- Cancelling an untouched queued call leaves active state usable. Existing synchronous overlap rejection remains NOT_STARTED and mixed-use guidance is explicit.
- No extra mailbox, process/session-per-bind model, remote object identity or actor runtime is introduced.
- Qualify two stateless workers with independent persistent service graphs/caches using held concurrent calls, without assuming round-robin scheduling. STATELESS provides no affinity or per-call reset; request/tenant authorization stays request-local. P01 measures duplicated cache memory.

**Verification:**
- [Junior implementation walkthrough: P07](../../../superpowers/plans/2026-11-03-portal-developer-experience-execution-guide.md#p07--state-locality-and-loss-boundaries) covers FIFO/locality controls, queued versus active cancellation and persistent stateless graphs.
- Run affected runtime/worker unit tests and `./gradlew :portals:runtime:integrationTest --tests '*PortalStatefulQueueIntegrationTest'` with real state-loss/physical-close controls.
- Run P01's state-locality comparison, `./gradlew build`, backlog validation and whitespace checks.

## Published counter checkpoint (2026-12-03)

The [independent staged consumer](../../../../tests/consumers/portal-plugin/README.md#stateful-counter-check)
passed on JDK 25 with fresh and unchanged locks. A generated singleton counter
returned 1, 2, and 3 from one worker, preserved state after a business error
and queued cancellation, and reported terminal state loss after worker exit.
Later calls failed before dispatch and a new runtime started at the initial
count. Remaining qualification includes same-group collaborator sharing,
independent stateless caches, and the P01 locality comparison.

## Worker locality verification (2026-12-05)

The real-worker suite first observed separate fixture counters across the two
stateful services. With the shared constructor-injected dictionary, the
bindings return 1, 2, and 3 in enqueue order from one PID. A combined dictionary
call returns a copied summary and rejects unknown entries without losing the
worker. Independent stateful groups start with separate counters and PIDs.
Two held stateless checkouts show that each worker advances its own counter
across calls. All three locality cases verify physical child retirement.

The focused runtime and worker checks passed 43 tests along with integration
lint. The staged P01 comparison passed three timing forks and five deployment
layouts. Its cache-locality receipt records initialization and reuse separately
for the same worker PIDs, and the memory samples cover each populated cache.
The [service guide](../../../guides/portal-service-isolation.md) documents group
sharing, synchronous overlap, and request-local authorization. The full host
build and containerized kernel checks passed.

---
<!-- id: issue-20261103-090026-517-qualify-actor-style-stateful-portal-bindings-on-th  file: issue-20261103-090026-517-qualify-actor-style-stateful-portal-bindings-on-th.md -->
