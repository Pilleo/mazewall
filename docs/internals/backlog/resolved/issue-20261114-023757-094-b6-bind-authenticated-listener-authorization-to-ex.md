---
title: "B6 bind authenticated listener authorization to exact Live worker task"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "core"
target_modules:
  - "enforcer"
  - "platform"
# Target union covers the accepted handshake and declared observation scope; membership is not qualification by Full003.
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/OwnedDomain.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/LiveValidationTransport.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/LiveTaskAuthorizer.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/PreparedHelperReadPlan.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/OwnedInvocation.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/api/ContainedExecutors.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/ConfinedHelperControl.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/ConfinedHelperJob.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/ConfinedHelperRelay.kt"
  - "enforcer/src/main/kotlin/io/mazewall/ffi/networking/ConfinedHelperChannel.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SocketHelperPool.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SocketHelperProcess.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SupervisorInstaller.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/LiveListenerHandler.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/LiveObservationProtocol.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SupervisorDaemonEngine.kt"
  - "enforcer/src/main/kotlin/io/mazewall/ffi/networking/SupervisorSeccompNotifInstaller.kt"
  - "enforcer/src/main/kotlin/io/mazewall/ffi/internal/OwnedStackScopingBootstrap.kt"
  - "platform/src/main/kotlin/io/mazewall/platform/seccomp/daemon/SeccompDaemonEngine.kt"
  - "enforcer/src/test/kotlin/io/mazewall/enforcer/internal/supervisor/LiveAuthorizationFlowTest.kt"
  - "enforcer/src/test/kotlin/io/mazewall/execution/ConfinedHelperRuntimeDrainTest.kt"
  - "enforcer/src/test/kotlin/io/mazewall/enforcer/supervisor/ConfinedHelperControlTest.kt"
  - "enforcer/src/test/kotlin/io/mazewall/enforcer/internal/supervisor/CoordinatorCleanupTest.kt"
  - "enforcer/src/test/kotlin/io/mazewall/enforcer/internal/supervisor/LiveDaemonHandoffTest.kt"
  - "enforcer/src/test/kotlin/io/mazewall/enforcer/internal/supervisor/LiveInstallationLifetimeTest.kt"
  - "enforcer/src/test/kotlin/io/mazewall/ffi/internal/OwnedStackScopingTestFixture.kt"
  - "enforcer/src/test/kotlin/io/mazewall/ArchitectureTest.kt"
  # Captured-reader prerequisite Stage 1 only; this does not release the Needed 3 remainder.
  - "platform/src/main/kotlin/io/mazewall/ffi/memory/TraceeMemoryReader.kt"
  - "platform/src/test/kotlin/io/mazewall/ffi/memory/TraceeMemoryReaderTest.kt"
target_symbols:
  - "OwnedDomain"
  - "LiveValidationTransport"
  - "OwnedInvocation"
  - "ContainedExecutors"
  - "ConfinedHelperControl"
  - "ConfinedHelperRelay"
  - "ConfinedHelperChannel"
  - "SupervisorInstaller"
  - "LiveListenerHandler"
  - "LiveObservationProtocol"
  - "SupervisorDaemonEngine"
  - "SupervisorSeccompNotifInstaller"
  - "OwnedStackScopingBootstrap"
  - "SeccompDaemonEngine"
  - "OwnedStackScopingTestFixture"
  - "ArchitectureTest"
  - "TraceeMemoryReader"
  - "TraceeMemoryReaderTest"
open_questions: false
updated: "2026-12-14"
---

# 🟢 [Resolved]: B6 bind authenticated listener authorization to exact Live worker task

**Context:**
The accepted B5 checkpoints establish bounded helper ownership and structural worker/task lifecycle, while production Live activation remains intentionally gated behind B7 (`ContainedExecutors.kt:162`, `OwnedDomain.kt:1540`). Earlier bounded checkpoints landed the first connection/listener handshake and task/corridor observation; see the [handshake evidence](../../evidence/tier-e-b6-listener-handshake-20261114.md), [observation evidence](../../evidence/tier-e-b6-task-corridor-observation-20261114.md), and observation controller decision (workspace-only artifact: `../../../../.superpowers/sdd/2026-11-08-tier-e-remaining-work/task2-current-interface-preparation/b6-task-observation-implementation001/controller-decision-20261114-001.md`). Stage 2 Live `ADDFD+SEND` authorization has now landed and is recorded in [the Stage 2 Live authorization evidence](../../evidence/tier-e-b6-live-authorization-addfd-20261214.md).

The authority chain follows the original `OwnedDomain` through `ContainedExecutors` and `SupervisorInstaller` into the private `LiveInstallationLifetime` and its original listener/session. This is not the Legacy `JVMValidationListener` seam and Live handling cannot fall back to Legacy inspection. Authenticate the actual validation socket peer against the original manager/domain before passing `SCM_RIGHTS`; a control-channel Ready/ACK, request field, or one-way peer credential alone is not proof of the accepted Setup binding. The daemon-side Live prelude must verify the parent and exact accepted Setup binding, associate the one-shot listener with that original session, and preserve the original admission record, socket, and listener. Legacy mode must remain unchanged and must never receive a Live decision or effect.

**Needed:**
1. **Accepted bounded connection/listener binding (2026-11-14):** Root accepted this first increment under `ACCEPT_BOUNDED_LISTENER_HANDSHAKE_WITH_PRODUCTION_GUARDS_CLOSED`; see the [portable evidence](../../evidence/tier-e-b6-listener-handshake-20261114.md) and controller decision (workspace-only artifact: `../../../../.superpowers/sdd/2026-11-08-tier-e-remaining-work/task2-current-interface-preparation/b6-listener-handshake-controller-decision-20261114-001.md`).
2. **Accepted bounded task/corridor observation (2026-11-14):** Root accepted `ACCEPT_BOUNDED_TASK_CORRIDOR_OBSERVATION_WITH_PRODUCTION_GUARDS_CLOSED`; see the [portable evidence](../../evidence/tier-e-b6-task-corridor-observation-20261114.md) and controller decision (workspace-only artifact: `../../../../.superpowers/sdd/2026-11-08-tier-e-remaining-work/task2-current-interface-preparation/b6-task-observation-implementation001/controller-decision-20261114-001.md`).
3. **Resolved — Stage 2 Live `ADDFD+SEND` authorization & helper read integration (2026-12-14):** Implemented `LiveObservationProtocol` `REQUEST_AUTHORIZE` (`VERSION = 1`), unlocked `LiveTaskAuthorizer` with double-snapshot + `isCurrent()` + `PreparedHelperReadPlan.resolveLiveRead` + `OwnedStackScopingBootstrap.narrowWithHandler`, non-blocking 3-phase `LiveListenerHandler` with pre/post-open `SECCOMP_IOCTL_NOTIF_ID_VALID` and `ConfinedHelperJob.beginDirectRead`, and `SupervisorReplyEffect.AddFdAndReply` (strictly no `CONTINUE`); see [Stage 2 evidence](../../evidence/tier-e-b6-live-authorization-addfd-20261214.md). Both production Live activation guards stay closed until dedicated B7 review.
4. For each bounded increment, run focused tests, then owning static/unit checks, then one coherent full gate. Preserve a Legacy control proving unchanged behavior. Synthetic already-installed physical-worker tests are not protected-native or real-helper-process qualification.

**Security constraints:**
- Keep the production Live guard closed and preserve Legacy behavior; fail closed on absent, malformed, mismatched, stale, replayed, or uncertain binding.
- No caller-selected domain/task authority, cached verdict, PID-only authority, socket-I/O/callback/copy under owner gates, or effect authority from observation.
- Preserve exact original owner/session/listener associations and revoke leases before replacement; keep all callback and copy work outside gates.
- Do not add public Native APIs or dependencies. Any required ABI/native boundary change needs separate explicit approval.

---

## Current Status

**Resolved (2026-12-14):** B6 Stage 2 Live `ADDFD+SEND` authorization landed (strictly zero `CONTINUE`, `SECCOMP_IOCTL_NOTIF_ID_VALID` checked before and after helper open, `AddFdAndReply` delivery, unlocked double-snapshot revalidation) and passed `231/231` focused tests (`LiveAuthorizationFlowTest` 5/5 + `LiveDaemonHandoffTest` 3/3 + `LiveInstallationLifetimeTest` 8/8 + `PreparedHelperReadPlanTest` 25/25 + `ConfinedHelperControlTest` 28/28 + `ArchitectureTest` 33/33 + `ConfinedHelperRuntimeDrainTest` 129/129) and `1,748` `:enforcer:test` unit tests (`2` skipped, `0` failures) alongside `:enforcer:unitCheck`, `ktlintCheck`, `detektMain`, `checkKotlinAbi`, `detektWarningRatchet`, `verifySupportedApiSurface`, and `verifyPackageTopology`. Both production Live activation guards (`ContainedExecutors.kt:162`, `OwnedDomain.kt:1540`) stay closed pending separate B7 activation review. See [Stage 2 evidence](../../evidence/tier-e-b6-live-authorization-addfd-20261214.md).

<!-- id: issue-20261114-023757-094-b6-bind-authenticated-listener-authorization-to-ex  file: issue-20261114-023757-094-b6-bind-authenticated-listener-authorization-to-ex.md -->

---

## Historical Checkpoints (Prior to Stage 2 Resolution)

*Preserved below for audit history; workspace `.superpowers` links below identify non-portable workspace receipts from those prior checkpoints.*

**Conditional receiver-retirement verification hold (historical snapshot):** See the receiver-retirement hold (workspace-only artifact: `../../../../.superpowers/sdd/2026-11-08-tier-e-remaining-work/task2-current-interface-preparation/b6-observation-receiver-retirement-hold-20261114-001.md`).

**Captured-reader prerequisite status update (historical snapshot, 2026-11-14):** See the captured-reader controller decision (workspace-only artifact: `../../../../.superpowers/sdd/2026-11-08-tier-e-remaining-work/task2-current-interface-preparation/b6-captured-reader-implementation001/controller-decision-20261114-001.md`) and independent platform audit (workspace-only artifact: `../../../../.superpowers/sdd/2026-11-08-tier-e-remaining-work/task2-manager-retirement-preparation/confined-handoff-step2-001/b6-captured-reader-platform-independent-audit-20261114-001.md`).

**Receiver-retirement regression and scoped implementation release (historical snapshot, 2026-11-14):** See the controller production release (workspace-only artifact: `../../../../.superpowers/sdd/2026-11-08-tier-e-remaining-work/task2-current-interface-preparation/b6-receiver-retirement-regression001/controller-production-release-20261114-001.md`) and independent audit (workspace-only artifact: `../../../../.superpowers/sdd/2026-11-08-tier-e-remaining-work/task2-manager-retirement-preparation/confined-handoff-step2-001/b6-receiver-retirement-full-independent-audit-20261114-001.md`).

### B6 original receiver-retirement ownership — accepted with explicit limits (historical, 2026-11-14)

Root accepted `ACCEPT_RECEIVER_RETIREMENT_FIX_WITH_EXPLICIT_LIMITS`; see [portable evidence](../../evidence/tier-e-b6-receiver-retirement-20261114.md), controller decision (`../../../../.superpowers/sdd/2026-11-08-tier-e-remaining-work/task2-current-interface-preparation/b6-receiver-retirement-implementation001/controller-decision-20261114-001.md`), and independent audit (`../../../../.superpowers/sdd/2026-11-08-tier-e-remaining-work/task2-manager-retirement-preparation/confined-handoff-step2-001/b6-receiver-retirement-full-independent-audit-20261114-001.md`).

### Private native proxy-argument prerequisite accepted (historical, 2026-11-14)

See [private native argument provenance evidence](../../evidence/tier-e-b6-native-argument-provenance-20261114.md).

### Native-only match wrapper prerequisite accepted (historical, 2026-11-14)

See [native-only wrapper evidence](../../evidence/tier-e-b6-native-match-wrapper-20261114.md).

The durable [Tier E pause/resume handoff](../../evidence/tier-e-pause-handoff-20261114.md) summarizes accepted bounded checkpoints prior to Stage 2 resolution.
