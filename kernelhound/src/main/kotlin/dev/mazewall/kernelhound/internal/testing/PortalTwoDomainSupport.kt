@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [reflection-boundary] PortalKernelHound.wrapCallback requires java.lang.reflect.Proxy/Method/InvocationTargetException.
@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelViolation
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.api.ScopeHandle
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.api.ViolationThread
import dev.mazewall.kernelhound.api.ViolationTiming
import dev.mazewall.platform.syscall.Syscall
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.lang.reflect.Proxy
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

// @ref: docs/architecture/proposal-testing-profiler.md

internal enum class PortalExecutionDomain(
    val label: String,
) {
    WORKER("portal-worker"),
    HOST_CALLBACK("portal-host-callback"),
}

/**
 * Pure two-domain routing, `@PortalCallback` proxy depth tracking, and `@PortalHandle` leak
 * coordination backing `PortalKernelHound.assertTwoDomainIoBoundary`.
 *
 * Intentionally holds ZERO `dev.mazewall.portal.*` imports to preserve `PackageCycleArchitectureTest`.
 */
internal object PortalTwoDomainSupport {
    internal const val CALLBACK_SCOPE_CLASS: String = "dev.mazewall.portal.wire.PortalCallbackScope"
    internal const val CALLBACK_SCOPE_HOST_METHOD: String = "withWorkerCallback"
    internal const val CALLBACK_SCOPE_WORKER_METHOD: String = "withActivePortalCall"
    internal const val LOOPBACK_BROKER_CLASS: String = "dev.mazewall.portal.testing.LoopbackWireBroker"
    internal const val LOOPBACK_BROKER_DISPATCH_METHOD: String = "executeScopedCall"
    internal const val WRAP_CALLBACK_CLASS: String = "dev.mazewall.kernelhound.internal.testing.PortalTwoDomainSupport"
    internal const val WRAP_CALLBACK_METHOD: String = "invokeCallbackProxy"

    private val callbackDepths = ConcurrentHashMap<Long, Int>()

    internal class HandleOutcome<T>(
        val value: T,
        val beforeHandles: Int,
        val afterHandles: Int,
    )

    private class TwoDomainTiming(
        val startNanos: AtomicLong = AtomicLong(0L),
        val closeNanos: AtomicLong = AtomicLong(0L),
        val afterClose: AtomicBoolean = AtomicBoolean(false),
    )

    private class TwoDomainOutcome<T>(
        val handleOutcome: HandleOutcome<T>,
        val snapshotState: ScopeSnapshotState,
        val afterFds: Set<DescriptorKey>,
    )

    private class TwoDomainHandlerContext(
        val scopeId: Long,
        val workerSpec: IoBoundarySpec,
        val hostCallbackSpec: IoBoundarySpec,
        val workerEvaluator: IoBoundaryEvaluator,
        val hostCallbackEvaluator: IoBoundaryEvaluator,
        val workerClassifier: FdClassifierConfig,
        val hostClassifier: FdClassifierConfig,
        val timing: TwoDomainTiming,
    )

    internal fun <C : Any> wrapCallback(
        callbackInterface: Class<C>,
        impl: C,
    ): C {
        require(callbackInterface.isInterface) {
            "callbackInterface must be an interface: ${callbackInterface.name}"
        }
        val proxy =
            Proxy.newProxyInstance(
                callbackInterface.classLoader,
                arrayOf(callbackInterface),
            ) { _, method, args -> invokeCallbackProxy(impl, method, args) }
        return callbackInterface.cast(proxy)
    }

    internal fun enterCallback(logicalThreadId: Long) {
        callbackDepths.compute(logicalThreadId) { _, current -> (current ?: 0) + 1 }
    }

    internal fun exitCallback(logicalThreadId: Long) {
        callbackDepths.compute(logicalThreadId) { _, current ->
            if (current == null || current <= 1) null else current - 1
        }
    }

    internal fun callbackDepth(logicalThreadId: Long): Int = callbackDepths[logicalThreadId] ?: 0

    internal fun clearCallbackDepthsForTest() {
        callbackDepths.clear()
    }

    internal fun findBoundaryDomainInFrames(frames: List<StackTraceElement>): PortalExecutionDomain? {
        for (frame in frames) {
            if (isHostCallbackBoundaryFrame(frame)) {
                return PortalExecutionDomain.HOST_CALLBACK
            }
            if (isWorkerBoundaryFrame(frame)) {
                return PortalExecutionDomain.WORKER
            }
        }
        return null
    }

    internal fun classifyDomain(
        hasExplicitCallbackDepth: Boolean,
        checkFramesWhenExplicitDepth: Boolean,
        framesProvider: () -> List<StackTraceElement>,
    ): PortalExecutionDomain =
        if (hasExplicitCallbackDepth && !checkFramesWhenExplicitDepth) {
            PortalExecutionDomain.HOST_CALLBACK
        } else {
            val frameDomain = findBoundaryDomainInFrames(framesProvider())
            when {
                frameDomain != null -> frameDomain
                hasExplicitCallbackDepth -> PortalExecutionDomain.HOST_CALLBACK
                else -> PortalExecutionDomain.WORKER
            }
        }

    internal fun checkHandleDelta(
        forbidUnclosedPortalHandles: Boolean,
        beforeHandles: Int,
        afterHandles: Int,
    ): KernelViolation? {
        if (!forbidUnclosedPortalHandles || afterHandles <= beforeHandles) return null
        val leaked = afterHandles - beforeHandles
        return buildSyntheticScopeViolation(
            ViolationRule.UNCLOSED_PORTAL_HANDLE,
            "$leaked unclosed @PortalHandle(s) leaked (before=$beforeHandles, after=$afterHandles)",
        )
    }

    internal fun <T> captureHandleOutcome(
        forbidUnclosedPortalHandles: Boolean,
        activeHandleCount: () -> Int,
        block: () -> T,
    ): HandleOutcome<T> {
        val beforeHandles = if (forbidUnclosedPortalHandles) activeHandleCount() else 0
        val value = block()
        val afterHandles = if (forbidUnclosedPortalHandles) activeHandleCount() else beforeHandles
        return HandleOutcome(value, beforeHandles, afterHandles)
    }

    internal fun combineViolations(
        workerViolations: List<KernelViolation>,
        hostCallbackViolations: List<KernelViolation>,
        forbidUnclosedPortalHandles: Boolean,
        beforeHandles: Int,
        afterHandles: Int,
    ): List<KernelViolation> {
        val combined = ArrayList<KernelViolation>(workerViolations.size + hostCallbackViolations.size + 1)
        for (violation in workerViolations) {
            combined.add(tagViolation(violation, PortalExecutionDomain.WORKER))
        }
        for (violation in hostCallbackViolations) {
            combined.add(tagViolation(violation, PortalExecutionDomain.HOST_CALLBACK))
        }
        checkHandleDelta(forbidUnclosedPortalHandles, beforeHandles, afterHandles)?.let(combined::add)
        return combined
    }

    internal fun tagViolation(
        violation: KernelViolation,
        domain: PortalExecutionDomain,
    ): KernelViolation {
        val prefix = "[${domain.label}]"
        val taggedDetail =
            if (violation.detail.startsWith(prefix)) {
                violation.detail
            } else {
                "$prefix ${violation.detail}"
            }
        return KernelViolation(
            rule = violation.rule,
            syscallName = violation.syscallName,
            syscallNumber = violation.syscallNumber,
            thread =
                ViolationThread(
                    tid = violation.tid,
                    logicalThreadId = violation.logicalThreadId,
                    threadName = violation.threadName,
                    isVirtualThread = violation.isVirtualThread,
                ),
            timing = ViolationTiming(violation.offsetMillis, violation.afterScopeClose, violation.recordedAt),
            fdMetadata = violation.fdMetadata,
            detail = taggedDetail,
            stackTrace = violation.stackTrace,
        )
    }

    internal fun createRoutingHandler(
        workerEvaluator: IoBoundaryEvaluator,
        hostCallbackEvaluator: IoBoundaryEvaluator,
        evaluateAndResolveDomain: (InspectedNotifContext) -> PortalExecutionDomain?,
    ): InspectedNotifHandler {
        val pendingDomains = ConcurrentHashMap<Long, PortalExecutionDomain>()
        return object : InspectedNotifHandler {
            override fun handle(ctx: InspectedNotifContext): NotifDecision {
                val domain = evaluateAndResolveDomain(ctx) ?: return NotifDecision.ContinueUnstaged
                val evaluator = selectForDomain(domain, workerEvaluator, hostCallbackEvaluator)
                val pending = evaluator.hasPending(ctx.notifId)
                if (pending && ctx.notifId > 0L) {
                    pendingDomains[ctx.notifId] = domain
                }
                return if (pending) NotifDecision.Continue else NotifDecision.ContinueUnstaged
            }

            override fun onCommit(
                notifId: Long,
                valid: Boolean,
            ) = onCommit(notifId, valid, abortedByFault = false)

            override fun onCommit(
                notifId: Long,
                valid: Boolean,
                abortedByFault: Boolean,
            ) {
                val domain = pendingDomains.remove(notifId) ?: return
                selectForDomain(domain, workerEvaluator, hostCallbackEvaluator).onCommit(notifId, valid, abortedByFault)
            }

            override fun onInspectionExpired(notifId: Long) {
                val domain = pendingDomains.remove(notifId) ?: PortalExecutionDomain.WORKER
                selectForDomain(domain, workerEvaluator, hostCallbackEvaluator).onInspectionExpired(notifId)
            }

            override fun onInspectionExpired(
                notifId: Long,
                tid: Int,
                syscallNr: Int,
                syscallName: String?,
            ) {
                val domain = pendingDomains.remove(notifId) ?: PortalExecutionDomain.WORKER
                selectForDomain(domain, workerEvaluator, hostCallbackEvaluator)
                    .onInspectionExpired(notifId, tid, syscallNr, syscallName)
            }
        }
    }

    internal fun <T> execute(
        workerSpec: IoBoundarySpec,
        hostCallbackSpec: IoBoundarySpec,
        activeHandleCount: () -> Int,
        forbidUnclosedPortalHandles: Boolean,
        block: () -> T,
    ): T? {
        validateLayer1BudgetPorts(workerSpec, hostCallbackSpec)
        if (!passesGates(workerSpec, hostCallbackSpec)) return null
        val timing = TwoDomainTiming()
        return ActiveTaskRegistry.runInScope { scopeId ->
            val context = createContext(scopeId, workerSpec, hostCallbackSpec, timing)
            recordPreExistingIoUring(context)
            val layer1Handle = openLayer1HandleIfNeeded(workerSpec, hostCallbackSpec)
            val handler =
                createRoutingHandler(context.workerEvaluator, context.hostCallbackEvaluator) { ctx ->
                    inspectAndRoute(ctx, context)
                }
            try {
                val outcome = runWithSnapshots(context, handler, activeHandleCount, forbidUnclosedPortalHandles, block)
                finalizeAndAssert(context, layer1Handle, outcome, forbidUnclosedPortalHandles)
                outcome.handleOutcome.value
            } finally {
                if (layer1Handle != null) {
                    InternalSnapshotGuard.guarded { layer1Handle.abort() }
                }
            }
        }
    }

    internal fun passesGates(
        workerSpec: IoBoundarySpec,
        hostCallbackSpec: IoBoundarySpec,
        checkPlatform: (OnUnsupportedPlatform) -> Boolean = TestProfilerRuntime::checkPlatformGate,
        checkLayer1: (OnUnsupportedPlatform) -> Boolean = TestProfilerRuntime::checkLayer1ByteBudgetGate,
    ): Boolean {
        val platformPolicy = strictestPolicy(workerSpec.onUnsupportedPlatform, hostCallbackSpec.onUnsupportedPlatform)
        if (!checkPlatform(platformPolicy)) return false
        val layer1Policy = effectiveLayer1Policy(workerSpec, hostCallbackSpec)
        return layer1Policy == null || checkLayer1(layer1Policy)
    }

    private fun createContext(
        scopeId: Long,
        workerSpec: IoBoundarySpec,
        hostCallbackSpec: IoBoundarySpec,
        timing: TwoDomainTiming,
    ): TwoDomainHandlerContext =
        TwoDomainHandlerContext(
            scopeId = scopeId,
            workerSpec = workerSpec,
            hostCallbackSpec = hostCallbackSpec,
            workerEvaluator = createEvaluator(scopeId, workerSpec),
            hostCallbackEvaluator = createEvaluator(scopeId, hostCallbackSpec),
            workerClassifier = FdClassifierConfig(workerSpec.dbPorts, workerSpec.dbUnixPrefixes),
            hostClassifier = FdClassifierConfig(hostCallbackSpec.dbPorts, hostCallbackSpec.dbUnixPrefixes),
            timing = timing,
        )

    private fun createEvaluator(
        scopeId: Long,
        spec: IoBoundarySpec,
    ): IoBoundaryEvaluator =
        IoBoundaryEvaluator(
            spec = spec,
            isOwnerTaskActive = { ownerId -> ActiveTaskRegistry.isLogicalThreadActiveInScope(scopeId, ownerId) },
            descendantInspector = IoBoundaryCompanionInspection.createDescendantInspectorIfNeeded(spec),
        )

    private fun recordPreExistingIoUring(context: TwoDomainHandlerContext) {
        if (!context.workerSpec.allowIoUring) {
            context.workerEvaluator.recordPreExistingIoUringViolations(ZeroCopySyscallInspector.scanPreExistingIoUringViolations())
        } else if (!context.hostCallbackSpec.allowIoUring) {
            context.hostCallbackEvaluator.recordPreExistingIoUringViolations(ZeroCopySyscallInspector.scanPreExistingIoUringViolations())
        }
    }

    private fun openLayer1HandleIfNeeded(
        workerSpec: IoBoundarySpec,
        hostCallbackSpec: IoBoundarySpec,
    ): ScopeHandle? {
        val layer1Spec =
            when {
                workerSpec.maxDbBytesTransferred != null -> workerSpec
                hostCallbackSpec.maxDbBytesTransferred != null -> hostCallbackSpec
                else -> null
            }
        return layer1Spec?.let { IoBoundaryEvaluator.openLayer1HandleIfNeeded(it, gate = { true }) }
    }

    private fun <T> runWithSnapshots(
        context: TwoDomainHandlerContext,
        handler: InspectedNotifHandler,
        activeHandleCount: () -> Int,
        forbidUnclosedPortalHandles: Boolean,
        block: () -> T,
    ): TwoDomainOutcome<T> {
        val checkFdLeaks = context.workerSpec.forbidFdLeaks || context.hostCallbackSpec.forbidFdLeaks
        val checkThreadLeaks = context.workerSpec.forbidThreadLeaks || context.hostCallbackSpec.forbidThreadLeaks
        val snapshotState =
            ScopeSnapshotState.captureBefore(
                forbidFdLeaks = checkFdLeaks,
                forbidThreadLeaks = checkThreadLeaks,
                snapshotFds = { TestProfilerRuntime.snapshotLiveDescriptors(ensureSession = true) },
                snapshotThreadIds = { ThreadLeakSnapshot.captureThreadIds() },
            )
        val maxOrphanWindowMs = computeMaxOrphanWindowMs(context.workerSpec, context.hostCallbackSpec)
        val handleOutcome =
            TestProfilerRuntime.withActiveHandler(
                ruleMask = TestProfilerRuntime.RULE_IO_BOUNDARY,
                forwardFutex = false,
                handler = handler,
            ) {
                context.timing.startNanos.set(System.nanoTime())
                try {
                    captureHandleOutcome(forbidUnclosedPortalHandles, activeHandleCount, block)
                } finally {
                    context.timing.closeNanos.set(System.nanoTime())
                    context.timing.afterClose.set(true)
                    if (maxOrphanWindowMs > 0L) {
                        IoBoundarySession.awaitOrphanWindow(maxOrphanWindowMs)
                    }
                }
            }
        val afterFds = if (checkFdLeaks) TestProfilerRuntime.snapshotLiveDescriptors() else emptySet()
        return TwoDomainOutcome(handleOutcome, snapshotState, afterFds)
    }

    private fun <T> finalizeAndAssert(
        context: TwoDomainHandlerContext,
        layer1Handle: ScopeHandle?,
        outcome: TwoDomainOutcome<T>,
        forbidUnclosedPortalHandles: Boolean,
    ) {
        val bill = layer1Handle?.let { InternalSnapshotGuard.guarded { it.end() } }
        val workerTcp = accountTcpForSpec(bill, context.workerSpec)
        val hostTcp = accountTcpForSpec(bill, context.hostCallbackSpec)
        val workerReportsFdLeaks = context.workerSpec.forbidFdLeaks
        val hostReportsFdLeaks = !workerReportsFdLeaks && context.hostCallbackSpec.forbidFdLeaks
        val workerReportsThreadLeaks = context.workerSpec.forbidThreadLeaks
        val hostReportsThreadLeaks = !workerReportsThreadLeaks && context.hostCallbackSpec.forbidThreadLeaks
        finalizeEvaluator(context.workerEvaluator, context.workerSpec, context.workerClassifier, workerTcp, workerReportsFdLeaks, workerReportsThreadLeaks, outcome)
        finalizeEvaluator(context.hostCallbackEvaluator, context.hostCallbackSpec, context.hostClassifier, hostTcp, hostReportsFdLeaks, hostReportsThreadLeaks, outcome)
        val combined =
            combineViolations(
                workerViolations = context.workerEvaluator.violations(),
                hostCallbackViolations = context.hostCallbackEvaluator.violations(),
                forbidUnclosedPortalHandles = forbidUnclosedPortalHandles,
                beforeHandles = outcome.handleOutcome.beforeHandles,
                afterHandles = outcome.handleOutcome.afterHandles,
            )
        if (combined.isNotEmpty()) {
            throw MazewallAssertionError(combinedScopeName(context.workerSpec, context.hostCallbackSpec), combined)
        }
    }

    private fun accountTcpForSpec(
        bill: dev.mazewall.kernelhound.api.ScopedBillOfBehavior?,
        spec: IoBoundarySpec,
    ): TcpScopeAccounting =
        if (bill != null && spec.maxDbBytesTransferred != null) {
            IoBoundaryEvaluator.accountTcpBill(bill, spec.dbPorts)
        } else {
            TcpScopeAccounting(0L)
        }

    private fun <T> finalizeEvaluator(
        evaluator: IoBoundaryEvaluator,
        spec: IoBoundarySpec,
        classifierConfig: FdClassifierConfig,
        tcp: TcpScopeAccounting,
        reportsFdLeaks: Boolean,
        reportsThreadLeaks: Boolean,
        outcome: TwoDomainOutcome<T>,
    ) {
        val finalized =
            outcome.snapshotState.finalizeAgainst(
                spec = spec,
                classifierConfig = classifierConfig,
                afterFds = if (reportsFdLeaks) outcome.afterFds else emptySet(),
                inspectLeakedDescriptors = TestProfilerRuntime::inspectLeakedDescriptors,
                findLeakedThreads = ThreadLeakSnapshot::findLeakedThreads,
            )
        evaluator.finalizeScope(
            tcpBytesDelta = tcp.bytesDelta,
            beforeDescriptors = if (reportsFdLeaks) finalized.beforeFds else emptySet(),
            afterDescriptors = if (reportsFdLeaks) finalized.afterFds else emptySet(),
            unmeasurableByteReasons = tcp.unmeasurableReasons,
            leakedFdMetadata = if (reportsFdLeaks) finalized.leakedFdMetadata else emptyMap(),
            leakedThreads = if (reportsThreadLeaks) finalized.leakedThreads else emptyList(),
        )
    }

    private fun inspectAndRoute(
        ctx: InspectedNotifContext,
        context: TwoDomainHandlerContext,
    ): PortalExecutionDomain? {
        val initialCorr =
            ActiveTaskRegistry.resolveAtFreeze(
                tid = ctx.tid,
                captureStack = false,
                resolveUnregisteredPlatform = false,
                trappedSyscall = ctx.syscall,
            )
        if (InternalSnapshotGuard.isActive(initialCorr.logicalThreadId, ctx.tid)) return null
        val closed = context.timing.afterClose.get()
        val isAffiliated =
            if (closed) {
                ActiveTaskRegistry.isScopeAffiliated(context.scopeId, initialCorr.logicalThreadId, ctx.tid)
            } else {
                initialCorr.isTaskActive && ActiveTaskRegistry.isWithinScope(initialCorr.scopeId, context.scopeId)
            }
        val isIoUring = BlindSpotRules.isIoUringSubmission(ctx.syscall, ctx.args)
        if (!shouldRoute(closed, isAffiliated, isIoUring, ctx.syscall, context)) return null
        val domain = resolveExecutionDomain(ctx, initialCorr, isAffiliated, isIoUring, closed, context)
        IoBoundaryCompanionInspection.inspectAndEvaluate(
            ctx = ctx,
            scopeId = context.scopeId,
            classifierConfig = selectForDomain(domain, context.workerClassifier, context.hostClassifier),
            evaluator = selectForDomain(domain, context.workerEvaluator, context.hostCallbackEvaluator),
            spec = selectForDomain(domain, context.workerSpec, context.hostCallbackSpec),
            startNanos = context.timing.startNanos,
            afterClose = closed,
            closeNanos = context.timing.closeNanos,
        )
        return domain
    }

    private fun shouldRoute(
        closed: Boolean,
        isAffiliated: Boolean,
        isIoUring: Boolean,
        syscall: Syscall,
        context: TwoDomainHandlerContext,
    ): Boolean =
        isAffiliated ||
            closed ||
            (isIoUring && !closed) ||
            syscall in ZeroCopySyscallInspector.PROCESS_EXEC_SYSCALLS ||
            context.workerSpec.inspectDescendantProcesses ||
            context.hostCallbackSpec.inspectDescendantProcesses

    private fun resolveExecutionDomain(
        ctx: InspectedNotifContext,
        initialCorr: TaskCorrelation,
        isAffiliated: Boolean,
        isIoUring: Boolean,
        closed: Boolean,
        context: TwoDomainHandlerContext,
    ): PortalExecutionDomain {
        val hasExplicitDepth = callbackDepth(initialCorr.logicalThreadId) > 0
        val checkFramesWhenExplicit = context.workerSpec.captureStackTraces || context.hostCallbackSpec.captureStackTraces
        val shouldCheckTouchedFds =
            closed &&
                !isAffiliated &&
                !isIoUring &&
                context.workerSpec.forbidOrphanedAsyncIo &&
                context.hostCallbackSpec.forbidOrphanedAsyncIo
        val orphanFds = if (shouldCheckTouchedFds) inspectOrphanFdsForRouting(ctx, context.workerClassifier) else emptyList()
        return resolveDomainWithFrames(
            input =
                DomainRoutingInput(
                    isAffiliated = isAffiliated,
                    hasExplicitDepth = hasExplicitDepth,
                    checkFramesWhenExplicit = checkFramesWhenExplicit,
                    closed = closed,
                    isIoUring = isIoUring,
                    isExec = ctx.syscall in ZeroCopySyscallInspector.PROCESS_EXEC_SYSCALLS,
                    workerSpec = context.workerSpec,
                    hostCallbackSpec = context.hostCallbackSpec,
                    touchedByWorker = orphanFds.any { context.workerEvaluator.isTouchedFd(it) },
                    touchedByHost = orphanFds.any { context.hostCallbackEvaluator.isTouchedFd(it) },
                ),
            framesProvider = {
                ActiveTaskRegistry
                    .resolveAtFreeze(ctx.tid, initialCorr.osThreadName, trappedSyscall = ctx.syscall)
                    .stackTrace
            },
        )
    }

    private fun invokeCallbackProxy(
        impl: Any,
        method: Method,
        args: Array<out Any?>?,
    ): Any? {
        val actualArgs = args.orEmpty()
        if (isObjectMethod(method)) {
            return invokeUnwrapped(impl, method, actualArgs)
        }
        val logicalThreadId = Thread.currentThread().threadId()
        enterCallback(logicalThreadId)
        try {
            return invokeUnwrapped(impl, method, actualArgs)
        } finally {
            exitCallback(logicalThreadId)
        }
    }

    private fun invokeUnwrapped(
        impl: Any,
        method: Method,
        args: Array<out Any?>,
    ): Any? =
        try {
            // SUPPRESSION-RATIONALE: [reflection-boundary] Method.invoke exposes only a vararg invocation API.
            @Suppress("SpreadOperator")
            method.invoke(impl, *args)
        } catch (wrapped: InvocationTargetException) {
            throw wrapped.cause ?: wrapped
        }
}

internal fun strictestPolicy(
    first: OnUnsupportedPlatform,
    second: OnUnsupportedPlatform,
): OnUnsupportedPlatform =
    when (first) {
        OnUnsupportedPlatform.FAIL_ALWAYS -> OnUnsupportedPlatform.FAIL_ALWAYS
        OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX ->
            when (second) {
                OnUnsupportedPlatform.FAIL_ALWAYS -> OnUnsupportedPlatform.FAIL_ALWAYS
                OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX,
                OnUnsupportedPlatform.SKIP_ALWAYS,
                -> OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX
            }
        OnUnsupportedPlatform.SKIP_ALWAYS -> second
    }

internal fun effectiveLayer1Policy(
    workerSpec: IoBoundarySpec,
    hostCallbackSpec: IoBoundarySpec,
): OnUnsupportedPlatform? =
    when {
        workerSpec.maxDbBytesTransferred != null && hostCallbackSpec.maxDbBytesTransferred != null ->
            strictestPolicy(workerSpec.onUnsupportedPlatform, hostCallbackSpec.onUnsupportedPlatform)
        workerSpec.maxDbBytesTransferred != null -> workerSpec.onUnsupportedPlatform
        hostCallbackSpec.maxDbBytesTransferred != null -> hostCallbackSpec.onUnsupportedPlatform
        else -> null
    }

internal fun validateLayer1BudgetPorts(
    workerSpec: IoBoundarySpec,
    hostCallbackSpec: IoBoundarySpec,
) {
    if (workerSpec.maxDbBytesTransferred == null || hostCallbackSpec.maxDbBytesTransferred == null) return
    val workerPorts = workerSpec.dbPorts
    val hostPorts = hostCallbackSpec.dbPorts
    require(workerPorts.isNotEmpty() && hostPorts.isNotEmpty()) {
        "Cannot enforce maxDbBytesTransferred on both worker and host callback domains unless both specify non-empty disjoint dbPorts " +
            "(two-domain mode uses a single shared Layer 1 ScopeHandle; empty dbPorts matches all DB ports). " +
            "Got workerDbPorts=$workerPorts, hostDbPorts=$hostPorts"
    }
    val overlap = workerPorts.intersect(hostPorts)
    require(overlap.isEmpty()) {
        "Cannot enforce maxDbBytesTransferred on both worker and host callback domains with overlapping dbPorts $overlap " +
            "(two-domain mode uses a single shared Layer 1 ScopeHandle). Use disjoint dbPorts or enforce maxDbBytesTransferred on only one domain."
    }
}

internal data class DomainRoutingInput(
    val isAffiliated: Boolean,
    val hasExplicitDepth: Boolean,
    val checkFramesWhenExplicit: Boolean,
    val closed: Boolean,
    val isIoUring: Boolean,
    val isExec: Boolean,
    val workerSpec: IoBoundarySpec,
    val hostCallbackSpec: IoBoundarySpec,
    val touchedByWorker: Boolean = false,
    val touchedByHost: Boolean = false,
)

internal fun resolveDomainWithFrames(
    input: DomainRoutingInput,
    framesProvider: () -> List<StackTraceElement>,
): PortalExecutionDomain =
    when {
        input.isAffiliated ->
            PortalTwoDomainSupport.classifyDomain(input.hasExplicitDepth, input.checkFramesWhenExplicit, framesProvider)
        input.isIoUring && !input.closed ->
            resolveUnaffiliatedOpenIoUringDomain(input, framesProvider)
        else ->
            resolveUnaffiliatedDomain(
                hasExplicitDepth = input.hasExplicitDepth,
                closed = input.closed,
                isIoUring = input.isIoUring,
                isExec = input.isExec,
                workerSpec = input.workerSpec,
                hostCallbackSpec = input.hostCallbackSpec,
                touchedByWorker = input.touchedByWorker,
                touchedByHost = input.touchedByHost,
            )
    }

private fun resolveUnaffiliatedOpenIoUringDomain(
    input: DomainRoutingInput,
    framesProvider: () -> List<StackTraceElement>,
): PortalExecutionDomain =
    if (input.hasExplicitDepth && !input.checkFramesWhenExplicit) {
        PortalExecutionDomain.HOST_CALLBACK
    } else {
        PortalTwoDomainSupport.findBoundaryDomainInFrames(framesProvider())
            ?: resolveUnaffiliatedDomain(
                hasExplicitDepth = input.hasExplicitDepth,
                closed = false,
                isIoUring = true,
                isExec = input.isExec,
                workerSpec = input.workerSpec,
                hostCallbackSpec = input.hostCallbackSpec,
            )
    }

internal fun resolveUnaffiliatedDomain(
    hasExplicitDepth: Boolean,
    closed: Boolean,
    isIoUring: Boolean,
    isExec: Boolean,
    workerSpec: IoBoundarySpec,
    hostCallbackSpec: IoBoundarySpec,
    touchedByWorker: Boolean = false,
    touchedByHost: Boolean = false,
): PortalExecutionDomain =
    when {
        hasExplicitDepth -> PortalExecutionDomain.HOST_CALLBACK
        isIoUring && workerSpec.allowIoUring && !hostCallbackSpec.allowIoUring ->
            PortalExecutionDomain.HOST_CALLBACK
        closed -> resolveClosedUnaffiliatedDomain(workerSpec, hostCallbackSpec, touchedByWorker, touchedByHost)
        else -> resolveOpenUnaffiliatedDomain(isExec, workerSpec, hostCallbackSpec)
    }

private fun resolveOpenUnaffiliatedDomain(
    isExec: Boolean,
    workerSpec: IoBoundarySpec,
    hostCallbackSpec: IoBoundarySpec,
): PortalExecutionDomain {
    val workerChecksExec = workerSpec.forbidProcessExec || workerSpec.forbidLeakedExecFds
    val hostChecksExec = hostCallbackSpec.forbidProcessExec || hostCallbackSpec.forbidLeakedExecFds
    return when {
        isExec && !workerChecksExec && hostChecksExec -> PortalExecutionDomain.HOST_CALLBACK
        isExec && workerChecksExec && !hostChecksExec -> PortalExecutionDomain.WORKER
        !workerSpec.inspectDescendantProcesses && hostCallbackSpec.inspectDescendantProcesses ->
            PortalExecutionDomain.HOST_CALLBACK
        hostCallbackSpec.forbidOrphanedSubprocesses && !workerSpec.forbidOrphanedSubprocesses ->
            PortalExecutionDomain.HOST_CALLBACK
        else -> PortalExecutionDomain.WORKER
    }
}

private fun resolveClosedUnaffiliatedDomain(
    workerSpec: IoBoundarySpec,
    hostCallbackSpec: IoBoundarySpec,
    touchedByWorker: Boolean,
    touchedByHost: Boolean,
): PortalExecutionDomain =
    when {
        !workerSpec.forbidOrphanedAsyncIo && hostCallbackSpec.forbidOrphanedAsyncIo ->
            PortalExecutionDomain.HOST_CALLBACK
        workerSpec.forbidOrphanedAsyncIo && hostCallbackSpec.forbidOrphanedAsyncIo && touchedByHost && !touchedByWorker ->
            PortalExecutionDomain.HOST_CALLBACK
        else -> PortalExecutionDomain.WORKER
    }

internal fun inspectOrphanFdsForRouting(
    ctx: InspectedNotifContext,
    classifierConfig: FdClassifierConfig,
): List<ObservedFdMetadata> =
    when {
        IoBoundaryEffectRules.isExternalChildProcess(ctx.tid) -> emptyList()
        ctx.syscall in ZeroCopySyscallInspector.PROCESS_EXEC_SYSCALLS -> emptyList()
        ZeroCopySyscallInspector.isZeroCopySyscall(ctx.syscall) ->
            ZeroCopySyscallInspector
                .inspectDualFds(ctx.syscall, ctx.args, ctx.fdTable, classifierConfig)
                ?.toUniqueList()
                .orEmpty()
        !IoBoundaryCompanionInspection.needsSingleFdInspection(ctx.syscall) -> emptyList()
        else -> {
            val fd = BlindSpotRules.fdArgFor(ctx.syscall, ctx.args)
            if (fd < 0) {
                emptyList()
            } else {
                listOfNotNull(
                    ctx.fdTable.inspect(fd, classifierConfig, connectTarget = null, cacheObservedTarget = false)?.toPublic(),
                )
            }
        }
    }

private fun isObjectMethod(method: Method): Boolean =
    when (method.name) {
        "equals" -> method.parameterCount == 1 && method.parameterTypes[0] == Any::class.java
        "hashCode" -> method.parameterCount == 0
        "toString" -> method.parameterCount == 0
        else -> false
    }

private fun isHostCallbackBoundaryFrame(frame: StackTraceElement): Boolean =
    (
        frame.className == PortalTwoDomainSupport.CALLBACK_SCOPE_CLASS &&
            frame.methodName == PortalTwoDomainSupport.CALLBACK_SCOPE_HOST_METHOD
    ) ||
        (
            frame.className == PortalTwoDomainSupport.WRAP_CALLBACK_CLASS &&
                frame.methodName == PortalTwoDomainSupport.WRAP_CALLBACK_METHOD
        )

private fun isWorkerBoundaryFrame(frame: StackTraceElement): Boolean =
    (
        frame.className == PortalTwoDomainSupport.LOOPBACK_BROKER_CLASS &&
            frame.methodName == PortalTwoDomainSupport.LOOPBACK_BROKER_DISPATCH_METHOD
    ) ||
        (
            frame.className == PortalTwoDomainSupport.CALLBACK_SCOPE_CLASS &&
                frame.methodName == PortalTwoDomainSupport.CALLBACK_SCOPE_WORKER_METHOD
        )

private fun computeMaxOrphanWindowMs(
    workerSpec: IoBoundarySpec,
    hostCallbackSpec: IoBoundarySpec,
): Long =
    maxOf(
        if (workerSpec.forbidOrphanedAsyncIo) workerSpec.orphanWindow.toMillis() else 0L,
        if (hostCallbackSpec.forbidOrphanedAsyncIo) hostCallbackSpec.orphanWindow.toMillis() else 0L,
    )

private fun combinedScopeName(
    workerSpec: IoBoundarySpec,
    hostCallbackSpec: IoBoundarySpec,
): String =
    if (workerSpec.scopeName == hostCallbackSpec.scopeName) {
        workerSpec.scopeName
    } else {
        "${workerSpec.scopeName}+${hostCallbackSpec.scopeName}"
    }

private fun <T> selectForDomain(
    domain: PortalExecutionDomain,
    workerValue: T,
    hostCallbackValue: T,
): T =
    when (domain) {
        PortalExecutionDomain.WORKER -> workerValue
        PortalExecutionDomain.HOST_CALLBACK -> hostCallbackValue
    }
