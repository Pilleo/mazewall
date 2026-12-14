# Tier E B6 Stage 2 Live `ADDFD+SEND` Authorization & B5 D4 Helper Read Resolution (2026-12-14)

- **Related Issues:** [issue-20261114-023757-094](../backlog/resolved/issue-20261114-023757-094-b6-bind-authenticated-listener-authorization-to-ex.md), [issue-20261108-141254-842](../backlog/resolved/issue-20261108-141254-842-b5-d4-bind-captured-engine-confined-helper-authori.md)
- **Prior Baseline:** [Pause/resume handoff](tier-e-pause-handoff-20261114.md), [B6 listener handshake](tier-e-b6-listener-handshake-20261114.md), [B6 task/corridor observation](tier-e-b6-task-corridor-observation-20261114.md), [B2/T4 nonreach and retransform audit](tier-e-b2-nonreach-and-retransform-audit-20261214.md)
- **Production Guard Boundary:** Both production Live refusal guards ([`ContainedExecutors.kt:162`](../../../enforcer/src/main/kotlin/io/mazewall/enforcer/api/ContainedExecutors.kt#L162), [`OwnedDomain.kt:1540`](../../../enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/OwnedDomain.kt#L1540)) remain intentionally closed until a dedicated B7 activation and lock-order audit. Zero public API, `:platform` ABI, or native DSO changes were made.

---

## 1. B6 Stage 2 Live `ADDFD+SEND` Authorization Pipeline

### 1.1 Wire Protocol (`LiveObservationProtocol.kt`)
- Preserves wire `VERSION = 1` for backwards compatibility with existing v1 frame validation (rejecting unknown wire versions such as `version = 2`), differentiating frames by `kind`:
  - `REQUEST_OBSERVE = 1` (104B request / 108B matched boolean reply).
  - `REQUEST_AUTHORIZE = 2` (104B request / `AUTHORIZATION_HEADER_BYTES` = 124B header + bounded UTF-8 suffix bytes `1..4095`).
- Enforces `expectedOpenFlags(notification)` pre-check and `parseAuthorizationHeader(...)` echo verification against open flags masked by `LIVE_ALLOWED_OPEN_FLAGS = O_CLOEXEC | 0x8000` (`0x88000`) and strict scalar invariants (`ARCH == AUDIT_ARCH_X86_64`, `open`/`openat` only, `dirfd == AT_FDCWD` for `openat`, non-null path pointer, `mode == 0`, zero high 32 bits in flags).

### 1.2 Parent-Side Authorizer & Domain Binding (`OwnedDomain.kt`, `LiveTaskAuthorizer.kt`, `OwnedStackScopingBootstrap.kt`, `SupervisorInstaller.kt`)
- `LiveInstallationLifetime.runReceiver` (`SupervisorInstaller.kt:623-635`) parses `REQUEST_OBSERVE` vs `REQUEST_AUTHORIZE` frames and routes `REQUEST_AUTHORIZE` through `LiveValidationTransport` / `LiveObservationEndpoint.authorize(request)`.
- `OwnedDomain.LiveTaskAdmission.authorizeLiveTask` (`OwnedDomain.kt:867-884`) claims `(claim, helperPlan, FrozenStackScoping.Live)` under `OwnedDomain.lock`, releases `lock`, and invokes `LiveTaskAuthorizer.authorize` unlocked (no socket I/O, tracee memory read, `matchLiveArguments`, snapshot copy, or `ScopingHandler` invocation inside `OwnedDomain.lock`).
- `LiveTaskAuthorizer.authorize` verifies:
  1. `parseLiveOpenRoute` against captured `bootstrap.routes`.
  2. First `LiveSnapshot` + `NativeStackContexts` `matchLiveArguments` (`Open0` / `Openat0`, preserving caller `Open0`-vs-`Openat0` binding specificity).
  3. Bounded NUL-terminated path read via `TraceeMemoryReader.captured(native)` inside a confined `NativeArena`.
  4. `PreparedHelperReadPlan.resolveLiveRead(rawPath)`.
  5. Optional narrowing `OwnedStackScopingBootstrap.narrowWithHandler` on `HelperPurpose.Application` opens without permitting handlers to widen paths outside `PreparedHelperReadPlan`.
  6. Second `LiveSnapshot` copy + second `matchLiveArguments` + `isCurrent()` liveness check before returning `LiveAuthorizationVerdict.AuthorizeRead`. Any mismatch or uncertainty fails closed with `LiveAuthorizationVerdict.Deny`.

### 1.3 Daemon-Side Non-Blocking 3-Phase `ADDFD+SEND` Reactor (`LiveListenerHandler.kt`, `ConfinedHelperJob.kt`, `ConfinedHelperControl.kt`, `SocketHelperPool.kt`, `SocketHelperProcess.kt`, `SupervisorDaemonEngine.kt`)
- `SupervisorDaemonEngine` constructs Live listeners with `authorizeEffects = true`; existing observation-only tests retain `authorizeEffects = false`.
- `LiveNotificationWork` uses sealed `AuthorizationState` (`Unstarted`, `AwaitHeader`, `AwaitSuffix`, `AwaitHelperRead`) with strictly non-blocking polling:
  - **Pre-open `ID_VALID`:** Before dispatching the confined helper read, checks `replies.isNotificationValid(notification.id)` (`SECCOMP_IOCTL_NOTIF_ID_VALID`), returning `-EPERM` if expired.
  - **Direct helper read exchange:** `LiveAdmission.beginLiveRead` checks session binding under `ConfinedHelperControl.gate`, releases the gate, and invokes `SocketHelperPool.Session.beginDirectRead` -> `ConfinedHelperJob.beginDirectRead(binding, purpose, index, suffix, deadline)` (assigning monotonic IDs under `ConfinedHelperJob.gate` without holding overlapping locks). `SocketHelperProcess` handles per-read `ConfinedDelivery.Direct` directly to `read.result`.
  - **Post-open `ID_VALID` & strictly no `CONTINUE`:** Upon `SupervisorDescriptorResult.Opened`, claims `pendingDescriptor` immediately, checks `admission.finish` and a second `replies.isNotificationValid`, closes `descriptor` cleanly on expiration/failure (`-EPERM`), and otherwise replies exclusively via `SupervisorReplyEffect.AddFdAndReply(descriptor, NewFdFlags.forOpen(OpenFlags(openFlags)))` (`SECCOMP_IOCTL_NOTIF_ADDFD | SECCOMP_ADDFD_FLAG_SEND`). `CONTINUE` is never emitted for Live opens.

---

## 2. B5 D4 Confined Helper Read Resolution & Worker-Readiness Symmetry

- `PreparedHelperReadPlan.resolveLiveRead(rawPath)` (`PreparedHelperReadPlan.kt:132-160`) rejects closed plans, relative paths, trailing slashes, empty segments, `.` / `..`, NUL bytes, non-member paths, and sibling-prefix escapes; confines explicit application subtree opens to `HelperPurpose.Application` index `0` with bounded relative suffix and exact reviewed runtime-support opens to `HelperPurpose.RuntimeSupport` indices `1..N` with suffix `"."`.
- `OwnedDomain.kt:297` aligns worker-thread pre-install `requireHelperReady` gating (`confined != null || liveHelperContext != null`) with domain preparation (`OwnedDomain.kt:260`), behind the still-closed `requireSupportedScopingStart(scoping)` guard at line `296` / `1540`.

---

## 3. Executed Verification (2026-12-14)

1. **Focused Stage 2, Protocol, Helper, Drain & ArchUnit Suite (`:enforcer:test`):**
   - Command:
     ```bash
     ./gradlew :enforcer:test \
       --tests io.mazewall.enforcer.internal.supervisor.LiveAuthorizationFlowTest \
       --tests io.mazewall.enforcer.internal.supervisor.LiveDaemonHandoffTest \
       --tests io.mazewall.enforcer.internal.supervisor.LiveInstallationLifetimeTest \
       --tests io.mazewall.enforcer.internal.supervisor.PreparedHelperReadPlanTest \
       --tests io.mazewall.ffi.networking.ConfinedHelperControlTest \
       --tests io.mazewall.enforcer.api.ArchitectureTest \
       --tests io.mazewall.enforcer.api.execution.ConfinedHelperRuntimeDrainTest
     ```
   - Result: **231/231 tests passed (0 failed, 0 skipped)** (`BUILD SUCCESSFUL`).
   - `LiveAuthorizationFlowTest` (`5/5` tests):
     - `LiveObservationProtocol` v1 observe vs `REQUEST_AUTHORIZE` round-trips, flag checks, and header/suffix tampering rejections.
     - `PreparedHelperReadPlan.resolveLiveRead` positive application/support resolution and adversarial path rejections.
     - B5 D4 `Live` helper-readiness symmetry (`requireHelperReady` failing closed prior to helper session attachment) and proof that both production Live activation guards (`ContainedExecutors.installOnCurrentThread`, `OwnedDomain.requireSupportedScopingStart`) remain closed with `UnsupportedOperationException("Live stack scoping dispatcher is not available")`.
     - Stage 2 positive `ADDFD+SEND` delivery with zero `CONTINUE` across `open0` (`O_CLOEXEC` and `0`), `openat0(AT_FDCWD)`, lowered-unsigned `openat` (`0xffffffff`), and `RuntimeSupport`, verifying payload contents via `/proc/self/fd/<srcFd>`.
     - Stage 2 fail-closed negative matrix (17 cases: write flags, non-zero mode, non-`AT_FDCWD` `dirfd`, mismatched `Open0`/`Openat0` route, `Unavailable`/`Unsupported`/`Corrupt` match, null path address, outside/traversal paths, handler `false`/throw/widening refusal, second-snapshot publication change, helper `ELOOP` symlink denial, pre-helper expired `ID_VALID` with `helperOpenCount == 0`, and post-helper expired `ID_VALID` asserting daemon-side `FileDescriptorRole.Generic` closure and zero FD leak).
2. **Enforcer Full Unit, Lint, Detekt, Coverage, ABI, Ratchet & Topology Gate:**
   - Command:
     ```bash
     ./gradlew :enforcer:unitCheck :enforcer:ktlintCheck :enforcer:detektMain :enforcer:checkKotlinAbi detektWarningRatchet verifySupportedApiSurface verifyPackageTopology
     ```
   - Result: **BUILD SUCCESSFUL** (`1,748` unit tests in `:enforcer:test`, `2` skipped, `0` failures, `0` errors; `:enforcer:ktlintCheck`, `:enforcer:detektMain`, `:enforcer:jacocoTestCoverageVerification`, `:enforcer:checkKotlinAbi`, `detektWarningRatchet`, `verifySupportedApiSurface`, and `verifyPackageTopology` all passed).
