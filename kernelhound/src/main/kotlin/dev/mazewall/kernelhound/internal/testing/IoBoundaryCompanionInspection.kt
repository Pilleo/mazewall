@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.ScopedBillOfBehavior
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Syscall
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Static `seccomp_unotify` inspection, affiliation, descendant remote-FD probing, and scope wiring
 * helpers extracted from [IoBoundaryEvaluator] so both files remain well under module size limits.
 */
internal object IoBoundaryCompanionInspection {
    private const val NANOS_PER_MILLI = 1_000_000.0

    private val FD_ARG_SYSCALLS =
        ZeroCopySyscallInspector.BASE_NETWORK_IO_SYSCALLS +
            ZeroCopySyscallInspector.FD_DISK_SYSCALLS +
            setOf(Syscall.BIND, Syscall.LISTEN)

    internal fun shouldReadConnectTarget(syscall: Syscall): Boolean =
        syscall == Syscall.CONNECT ||
            syscall == Syscall.BIND ||
            syscall == Syscall.SENDTO ||
            syscall == Syscall.SENDMSG ||
            syscall == Syscall.SENDMMSG

    internal fun createDescendantInspectorIfNeeded(spec: IoBoundarySpec): DescendantProcessInspector? {
        if (!spec.inspectDescendantProcesses) return null
        val native = LinuxNative.snapshot()
        return DescendantProcessInspector(
            native = native,
            fdTable = FdDescriptorTable(native),
            excludedPidProvider = TestProfilerRuntime::daemonPidOrNull,
        )
    }

    internal fun createHandler(
        scopeId: Long,
        classifierConfig: FdClassifierConfig,
        evaluator: IoBoundaryEvaluator,
        spec: IoBoundarySpec,
        startNanos: AtomicLong,
        afterClose: AtomicBoolean,
        closeNanos: AtomicLong = AtomicLong(0L),
    ): InspectedNotifHandler =
        object : InspectedNotifHandler {
            override fun handle(ctx: InspectedNotifContext): NotifDecision {
                inspectAndEvaluate(ctx, scopeId, classifierConfig, evaluator, spec, startNanos, afterClose.get(), closeNanos)
                return if (evaluator.hasPending(ctx.notifId)) NotifDecision.Continue else NotifDecision.ContinueUnstaged
            }

            override fun onCommit(
                notifId: Long,
                valid: Boolean,
            ) = onCommit(notifId, valid, abortedByFault = false)

            override fun onCommit(
                notifId: Long,
                valid: Boolean,
                abortedByFault: Boolean,
            ) = evaluator.onCommit(notifId, valid, abortedByFault)

            override fun onInspectionExpired(notifId: Long) = evaluator.onInspectionExpired(notifId)

            override fun onInspectionExpired(
                notifId: Long,
                tid: Int,
                syscallNr: Int,
                syscallName: String?,
            ) = evaluator.onInspectionExpired(notifId, tid, syscallNr, syscallName)
        }

    internal fun openLayer1HandleIfNeeded(
        spec: IoBoundarySpec,
        gate: () -> Boolean = { TestProfilerRuntime.checkLayer1ByteBudgetGate(spec.onUnsupportedPlatform) },
        begin: () -> dev.mazewall.kernelhound.api.ScopeHandle = {
            dev.mazewall.kernelhound.internal.scoped.ScopedBehaviorRunner.beginScope(
                spec.scopeName,
                dev.mazewall.kernelhound.api.ScopeOptions
                    .builder()
                    .excludeInJvmListeningSockets(false)
                    .build(),
                captureJfrAttribution = false,
            )
        },
    ): dev.mazewall.kernelhound.api.ScopeHandle? = IoBoundaryLayer1Bridge.openHandleIfNeeded(spec, gate, begin)

    internal fun finishTcpScope(
        handle: dev.mazewall.kernelhound.api.ScopeHandle?,
        dbPorts: Set<Int>,
    ): TcpScopeAccounting = IoBoundaryLayer1Bridge.finishTcpScope(handle, dbPorts)

    internal fun accountTcpBill(
        bill: ScopedBillOfBehavior,
        dbPorts: Set<Int>,
    ): TcpScopeAccounting = IoBoundaryLayer1Bridge.accountTcpBill(bill, dbPorts)

    internal fun <T> execute(
        spec: IoBoundarySpec,
        observationRecorder: dev.mazewall.kernelhound.internal.sbob.TestObservationRecorder? = null,
        block: () -> T,
    ): T {
        val observed = executeObservedInternal(spec, observationRecorder, block)
        observed.report.assertClean()
        return observed.value
    }

    internal fun <T> executeObserved(
        spec: IoBoundarySpec,
        observationRecorder: dev.mazewall.kernelhound.internal.sbob.TestObservationRecorder? = null,
        block: () -> T,
    ): dev.mazewall.kernelhound.api.IoBoundaryReport<T> = executeObservedInternal(spec, observationRecorder, block).report

    private class ObservedOutcome<T>(
        val value: T,
        val report: dev.mazewall.kernelhound.api.IoBoundaryReport<T>,
    )

    private fun <T> executeObservedInternal(
        spec: IoBoundarySpec,
        observationRecorder: dev.mazewall.kernelhound.internal.sbob.TestObservationRecorder? = null,
        block: () -> T,
    ): ObservedOutcome<T> {
        val classifierConfig = FdClassifierConfig(spec.dbPorts, spec.dbUnixPrefixes)
        val afterClose = AtomicBoolean(false)
        val startNanos = AtomicLong(0L)
        val closeNanos = AtomicLong(0L)
        return ActiveTaskRegistry.runInScope { scopeId ->
            val evaluator =
                IoBoundaryEvaluator(
                    spec = spec,
                    isOwnerTaskActive = { ownerId -> ActiveTaskRegistry.isLogicalThreadActiveInScope(scopeId, ownerId) },
                    observationRecorder = observationRecorder,
                    descendantInspector = createDescendantInspectorIfNeeded(spec),
                    scopeId = scopeId,
                )
            evaluator.resilienceRecorder?.recordScopeOpen(
                scopeId = scopeId,
                scopeName = spec.scopeName,
                forbidFdLeaks = spec.forbidFdLeaks,
                forbidThreadLeaks = spec.forbidThreadLeaks,
                forbidNativeThreadLeaks = spec.forbidNativeThreadLeaks,
            )
            if (!spec.allowIoUring) {
                evaluator.recordPreExistingIoUringViolations(ZeroCopySyscallInspector.scanPreExistingIoUringViolations())
            }
            val layer1Handle = openLayer1HandleIfNeeded(spec)
            val handler = createHandler(scopeId, classifierConfig, evaluator, spec, startNanos, afterClose, closeNanos)
            try {
                val outcome = runWithSnapshots(spec, handler, afterClose, startNanos, closeNanos, block)
                val leakedFds = if (spec.forbidFdLeaks) outcome.afterFds - outcome.beforeFds else emptySet()
                val leakedMeta =
                    if (leakedFds.isNotEmpty()) {
                        TestProfilerRuntime.inspectLeakedDescriptors(leakedFds, classifierConfig)
                    } else {
                        emptyMap()
                    }
                val leakedThreads =
                    if (spec.forbidThreadLeaks) {
                        ThreadLeakSnapshot.findLeakedThreads(
                            beforeIds = outcome.beforeThreadIds,
                            nonDaemonOnly = spec.forbidNonDaemonThreadLeaksOnly,
                            excludeRegex = spec.ignoredLeakedThreadNamePattern?.toRegex(),
                        )
                    } else {
                        emptyList()
                    }
                val leakedNativeTasks =
                    NativeTaskSnapshot.findLeakedTasksOrEmpty(
                        enabled = spec.forbidNativeThreadLeaks,
                        before = outcome.beforeNativeTasks,
                        after = outcome.afterNativeTasks,
                    )
                val tcpAccounting = finishTcpScope(layer1Handle, spec.dbPorts)
                evaluator.finalizeScope(
                    tcpBytesDelta = tcpAccounting.bytesDelta,
                    beforeDescriptors = outcome.beforeFds,
                    afterDescriptors = outcome.afterFds,
                    unmeasurableByteReasons = tcpAccounting.unmeasurableReasons,
                    leakedFdMetadata = leakedMeta,
                    leakedThreads = leakedThreads,
                    leakedNativeTasks = leakedNativeTasks,
                )
                ObservedOutcome(
                    value = outcome.value,
                    report =
                        dev.mazewall.kernelhound.api.IoBoundaryReport(
                            scopeName = spec.scopeName,
                            value = outcome.value,
                            violations = evaluator.violations(),
                            isSkipped = false,
                        ),
                )
            } finally {
                evaluator.resilienceRecorder?.recordScopeClose(scopeId, spec.scopeName)
                if (layer1Handle != null) {
                    InternalSnapshotGuard.guarded { layer1Handle.abort() }
                }
            }
        }
    }

    private class ScopeRunOutcome<T>(
        val value: T,
        val beforeFds: Set<DescriptorKey>,
        val afterFds: Set<DescriptorKey>,
        val beforeThreadIds: Set<Long>,
        val beforeNativeTasks: Map<NativeTaskKey, NativeTaskEntry>?,
        val afterNativeTasks: Map<NativeTaskKey, NativeTaskEntry>?,
    )

    private fun <T> runWithSnapshots(
        spec: IoBoundarySpec,
        handler: InspectedNotifHandler,
        afterClose: AtomicBoolean,
        startNanos: AtomicLong,
        closeNanos: AtomicLong,
        block: () -> T,
    ): ScopeRunOutcome<T> {
        val beforeFds =
            if (spec.forbidFdLeaks) {
                TestProfilerRuntime.snapshotLiveDescriptors(ensureSession = true)
            } else {
                emptySet()
            }
        val beforeThreadIds =
            if (spec.forbidThreadLeaks) {
                ThreadLeakSnapshot.captureThreadIds()
            } else {
                emptySet()
            }
        val beforeNativeTasks =
            if (spec.forbidNativeThreadLeaks) {
                NativeTaskSnapshot.capture(spec.onUnsupportedPlatform)
            } else {
                null
            }
        val value =
            TestProfilerRuntime.withActiveHandler(
                ruleMask = TestProfilerRuntime.RULE_IO_BOUNDARY,
                forwardFutex = false,
                handler = handler,
            ) {
                startNanos.set(System.nanoTime())
                try {
                    block()
                } finally {
                    closeNanos.set(System.nanoTime())
                    afterClose.set(true)
                    if (spec.forbidOrphanedAsyncIo && !spec.orphanWindow.isZero) {
                        IoBoundarySession.awaitOrphanWindow(spec.orphanWindow.toMillis())
                    }
                }
            }
        val afterFds = if (spec.forbidFdLeaks) TestProfilerRuntime.snapshotLiveDescriptors() else emptySet()
        val afterNativeTasks =
            if (spec.forbidNativeThreadLeaks && beforeNativeTasks != null) {
                NativeTaskSnapshot.capture(spec.onUnsupportedPlatform)
            } else {
                null
            }
        return ScopeRunOutcome(value, beforeFds, afterFds, beforeThreadIds, beforeNativeTasks, afterNativeTasks)
    }

    internal fun inspectAndEvaluate(
        ctx: InspectedNotifContext,
        scopeId: Long,
        classifierConfig: FdClassifierConfig,
        evaluator: IoBoundaryEvaluator,
        spec: IoBoundarySpec,
        startNanos: AtomicLong,
        afterClose: Boolean,
        closeNanos: AtomicLong = AtomicLong(0L),
    ) {
        val initialCorr =
            ActiveTaskRegistry.resolveAtFreeze(
                tid = ctx.tid,
                captureStack = false,
                resolveUnregisteredPlatform = false,
                trappedSyscall = ctx.syscall,
            )
        if (InternalSnapshotGuard.isActive(initialCorr.logicalThreadId, ctx.tid)) return
        val isAffiliated = resolveAffiliation(scopeId, ctx.tid, initialCorr, afterClose)
        val descendantRecord = resolveDescendantIfNeeded(isAffiliated, ctx.tid, scopeId, spec, evaluator, afterClose)
        val offsetMillis = computeOffsetMillis(startNanos, closeNanos, afterClose)
        if (BlindSpotRules.isIoUringSubmission(ctx.syscall, ctx.args)) {
            recordIoUringIfApplicable(ctx, initialCorr, evaluator, spec, offsetMillis, afterClose, isAffiliated, descendantRecord)
        } else if (!IoBoundaryEffectRules.isNegativeSockFdCapabilityProbe(ctx.syscall, ctx.args)) {
            val captureObservations = evaluator.observationRecorder != null
            val isExec = ctx.syscall in ZeroCopySyscallInspector.PROCESS_EXEC_SYSCALLS
            val remoteInspector = if (descendantRecord != null) evaluator.descendantInspector else null
            val zeroCopyFds = inspectZeroCopy(ctx, classifierConfig, descendantRecord, remoteInspector)
            val fdResult =
                if (zeroCopyFds == null) inspectFdResultForNotif(ctx, classifierConfig, spec, descendantRecord, remoteInspector) else null
            val fdMeta = zeroCopyFds?.primaryMeta() ?: fdResult?.toPublic()
            val externalChildExec =
                isExternalChildExec(isExec, afterClose, isAffiliated, spec, ctx.tid, captureObservations, descendantRecord != null)
            val shouldInspect =
                isAffiliated ||
                    descendantRecord != null ||
                    isTouchedInOrphan(afterClose, zeroCopyFds, fdMeta, evaluator) ||
                    externalChildExec
            if (shouldInspect) {
                val stackProvider = selectStackProvider(ctx, spec, initialCorr, captureObservations, externalChildExec, descendantRecord)
                val observation =
                    IoBoundaryEffectRules.buildObservation(
                        IoBoundaryEffectRules.ObservationBuildContext(
                            ctx = ctx,
                            spec = spec,
                            initialCorr = initialCorr,
                            offsetMillis = offsetMillis,
                            afterClose = afterClose,
                            isAffiliated = isAffiliated || externalChildExec || descendantRecord != null,
                            externalChildExec = externalChildExec || (isExec && descendantRecord != null),
                            isExec = isExec,
                            zeroCopyFds = zeroCopyFds,
                            fdResult = fdResult,
                            fdMeta = fdMeta,
                            captureObservations = captureObservations,
                            descendantProcess = descendantRecord,
                        ),
                        stackProvider,
                    )
                evaluator.evaluateSyscall(observation)
            }
        }
    }

    internal fun computeOffsetMillis(
        startNanos: AtomicLong,
        closeNanos: AtomicLong,
        afterClose: Boolean,
        nowNanos: Long = System.nanoTime(),
    ): Double {
        val anchor =
            if (afterClose) closeNanos.get().takeIf { it > 0L } ?: startNanos.get() else startNanos.get()
        return if (anchor > 0L) ((nowNanos - anchor).coerceAtLeast(0L)) / NANOS_PER_MILLI else 0.0
    }

    internal fun isExemptDescendantRuntimeRead(
        spec: IoBoundarySpec,
        descendantInspector: DescendantProcessInspector?,
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
        writeLike: Boolean,
    ): Boolean {
        val enabled =
            spec.inspectDescendantProcesses &&
                spec.ignoreDescendantSystemRuntimeReads &&
                descendantInspector != null &&
                obs.secondaryPathOperand == null
        if (!enabled) return false
        val descendantTgid = obs.eventMeta.descendantProcess?.tgid
        if (descendantTgid == null) {
            return isExemptHostChildStatObs(descendantInspector, obs, roles, writeLike)
        }
        return isExemptDescendantOwnObs(descendantInspector, obs, roles, writeLike, descendantTgid)
    }

    private fun isExemptDescendantOwnObs(
        descendantInspector: DescendantProcessInspector,
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
        writeLike: Boolean,
        descendantTgid: Int,
    ): Boolean =
        when (obs.syscall) {
            in ZeroCopySyscallInspector.PATH_DISK_SYSCALLS ->
                descendantInspector.isExemptSystemRuntimeRead(obs.syscall, resolveEffectivePathForExemption(obs), writeLike, descendantTgid)
            in ZeroCopySyscallInspector.FD_DISK_SYSCALLS ->
                roles.isNotEmpty() &&
                    roles.all { role ->
                        val path = role.meta.path ?: if (roles.size == 1) obs.pathOperand else null
                        descendantInspector.isExemptSystemRuntimeRead(obs.syscall, path, role.isWriteRole || writeLike, descendantTgid)
                    }
            Syscall.MMAP -> {
                val path = obs.pathOperand ?: obs.fdMeta?.path
                val mmapWriteLike = writeLike || BlindSpotRules.isSharedWriteMmap(obs.eventMeta.mmapFlags, obs.eventMeta.mmapProt)
                descendantInspector.isExemptSystemRuntimeRead(obs.syscall, path, mmapWriteLike, descendantTgid)
            }
            else -> false
        }

    private fun resolveEffectivePathForExemption(obs: IoSyscallObservation): String? {
        if (!obs.eventMeta.effectMeta.hasAtEmptyPathFlag || obs.pathOperand != "") {
            return obs.pathOperand
        }
        return if (obs.eventMeta.effectMeta.hasUnreadableRemoteFd) null else obs.fdMeta?.path
    }

    private fun isExemptHostChildStatObs(
        descendantInspector: DescendantProcessInspector,
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
        writeLike: Boolean,
    ): Boolean =
        when (obs.syscall) {
            in ZeroCopySyscallInspector.PATH_DISK_SYSCALLS ->
                descendantInspector.isExemptHostChildStatRead(obs.syscall, obs.pathOperand, writeLike)
            in ZeroCopySyscallInspector.FD_DISK_SYSCALLS ->
                roles.size == 1 &&
                    !roles[0].isWriteRole &&
                    !writeLike &&
                    descendantInspector.isExemptHostChildStatRead(obs.syscall, roles[0].meta.path ?: obs.pathOperand, false)
            else -> false
        }

    private fun resolveDescendantIfNeeded(
        isAffiliated: Boolean,
        tid: Int,
        scopeId: Long,
        spec: IoBoundarySpec,
        evaluator: IoBoundaryEvaluator,
        afterClose: Boolean,
    ): DescendantProcessRecord? {
        if (isAffiliated || !spec.inspectDescendantProcesses) return null
        val inspector = evaluator.descendantInspector ?: return null
        return inspector.resolveAffiliation(tid, scopeOpen = !afterClose) {
            if (spec.captureStackTraces) ActiveTaskRegistry.ScopeSpawner.captureStack(scopeId) else emptyList()
        }
    }

    private fun inspectZeroCopy(
        ctx: InspectedNotifContext,
        classifierConfig: FdClassifierConfig,
        descendant: DescendantProcessRecord?,
        remoteInspector: DescendantProcessInspector?,
    ): ZeroCopyFdMetadata? =
        when {
            !ZeroCopySyscallInspector.isZeroCopySyscall(ctx.syscall) -> null
            descendant == null || remoteInspector == null ->
                ZeroCopySyscallInspector.inspectDualFds(ctx.syscall, ctx.args, ctx.fdTable, classifierConfig)
            else -> inspectRemoteZeroCopy(ctx, classifierConfig, descendant, remoteInspector)
        }

    private fun inspectRemoteZeroCopy(
        ctx: InspectedNotifContext,
        classifierConfig: FdClassifierConfig,
        descendant: DescendantProcessRecord,
        remoteInspector: DescendantProcessInspector,
    ): ZeroCopyFdMetadata? {
        val operands = ZeroCopySyscallInspector.fdOperandsFor(ctx.syscall, ctx.args) ?: return null
        val inRes = operands.inFd?.let { remoteInspector.inspectRemoteFd(descendant.tgid, ctx.tid, it, classifierConfig, null) }
        val outRes =
            when {
                operands.outFd == null -> null
                operands.outFd == operands.inFd -> inRes
                else -> remoteInspector.inspectRemoteFd(descendant.tgid, ctx.tid, operands.outFd, classifierConfig, null)
            }
        return ZeroCopyFdMetadata(
            inFdMeta = inRes?.toPublic(),
            outFdMeta = outRes?.toPublic(),
            inUnreadable = inRes?.unreadableRemoteFd == true,
            outUnreadable = outRes?.unreadableRemoteFd == true,
        )
    }

    private fun selectStackProvider(
        ctx: InspectedNotifContext,
        spec: IoBoundarySpec,
        initialCorr: TaskCorrelation,
        captureObservations: Boolean,
        externalChildExec: Boolean,
        descendant: DescendantProcessRecord?,
    ): () -> List<StackTraceElement> =
        when {
            descendant != null -> {
                val attributed = listOf(DescendantProcessInspector.syntheticFrame(descendant)) + descendant.spawnerStack
                ({ attributed })
            }
            externalChildExec -> ({ emptyList() })
            else -> lazyStackProvider(ctx, spec, initialCorr, forceCapture = captureObservations)
        }

    private fun isTouchedInOrphan(
        afterClose: Boolean,
        zeroCopyFds: ZeroCopyFdMetadata?,
        fdMeta: ObservedFdMetadata?,
        evaluator: IoBoundaryEvaluator,
    ): Boolean = afterClose && (zeroCopyFds?.toUniqueList()?.any { evaluator.isTouchedFd(it) } ?: evaluator.isTouchedFd(fdMeta))

    private fun isExternalChildExec(
        isExec: Boolean,
        afterClose: Boolean,
        isAffiliated: Boolean,
        spec: IoBoundarySpec,
        tid: Int,
        captureObservations: Boolean,
        alreadyDescendant: Boolean,
    ): Boolean =
        !alreadyDescendant &&
            isExec &&
            !afterClose &&
            !isAffiliated &&
            (spec.forbidProcessExec || spec.forbidLeakedExecFds || captureObservations) &&
            IoBoundaryEffectRules.isExternalChildProcess(tid)

    private fun resolveAffiliation(
        scopeId: Long,
        tid: Int,
        initialCorr: TaskCorrelation,
        afterClose: Boolean,
    ): Boolean =
        if (afterClose) {
            ActiveTaskRegistry.isScopeAffiliated(scopeId, initialCorr.logicalThreadId, tid)
        } else {
            initialCorr.isTaskActive && ActiveTaskRegistry.isWithinScope(initialCorr.scopeId, scopeId)
        }

    private fun recordIoUringIfApplicable(
        ctx: InspectedNotifContext,
        initialCorr: TaskCorrelation,
        evaluator: IoBoundaryEvaluator,
        spec: IoBoundarySpec,
        offsetMillis: Double,
        afterClose: Boolean,
        isAffiliated: Boolean,
        descendant: DescendantProcessRecord?,
    ) {
        val effectiveAffiliated = isAffiliated || descendant != null
        if (afterClose && (!effectiveAffiliated || (!spec.forbidOrphanedAsyncIo && spec.allowIoUring))) return
        val captureObservations = evaluator.observationRecorder != null
        val stackProvider = selectStackProvider(ctx, spec, initialCorr, captureObservations, externalChildExec = false, descendant = descendant)
        evaluator.recordIoUringBypass(
            IoSyscallObservation(
                syscall = ctx.syscall,
                syscallNumber = ctx.syscallNumber,
                fdMeta = null,
                pathOperand = null,
                correlation = initialCorr,
                offsetMillis = offsetMillis,
                afterScopeClose = afterClose,
                isScopeAffiliated = if (afterClose) effectiveAffiliated else true,
                eventMeta =
                    IoEventMeta(
                        tid = ctx.tid,
                        notifId = ctx.notifId,
                        stackProvider = stackProvider,
                        descendantProcess = descendant,
                    ),
            ),
        )
    }

    private fun lazyStackProvider(
        ctx: InspectedNotifContext,
        spec: IoBoundarySpec,
        initialCorr: TaskCorrelation,
        forceCapture: Boolean = false,
    ): () -> List<StackTraceElement> {
        if (!spec.captureStackTraces && !forceCapture) return { emptyList() }
        val cached = AtomicReference<List<StackTraceElement>?>(null)
        return {
            cached.get() ?: run {
                val captured =
                    ActiveTaskRegistry
                        .resolveAtFreeze(ctx.tid, initialCorr.osThreadName, trappedSyscall = ctx.syscall)
                        .stackTrace
                if (cached.compareAndSet(null, captured)) captured else cached.get().orEmpty()
            }
        }
    }

    private fun inspectFdResultForNotif(
        ctx: InspectedNotifContext,
        classifierConfig: FdClassifierConfig,
        spec: IoBoundarySpec,
        descendant: DescendantProcessRecord?,
        remoteInspector: DescendantProcessInspector?,
    ): FdDescriptorTable.ObservedFdMetadataResult? =
        when {
            shouldInspectEmptyPathStat(spec) && GrantedDescriptorSupport.isEmptyPathStatSyscall(ctx.syscall, ctx.args) ->
                inspectEmptyPathStat(ctx, classifierConfig, descendant, remoteInspector)
            !needsSingleFdInspection(ctx.syscall) -> null
            else -> inspectSingleFdOperand(ctx, classifierConfig, descendant, remoteInspector)
        }

    private fun shouldInspectEmptyPathStat(spec: IoBoundarySpec): Boolean =
        spec.forbidDiskIo ||
            spec.allowedGrantedDescriptors.isNotEmpty() ||
            spec.allowedReadOnlyPathPrefixes.isNotEmpty() ||
            spec.allowedReadWritePathPrefixes.isNotEmpty() ||
            spec.inspectDescendantProcesses

    internal fun needsSingleFdInspection(syscall: Syscall): Boolean = syscall == Syscall.MMAP || syscall in FD_ARG_SYSCALLS || IoBoundaryEffectRules.shouldInspectFd(syscall)

    private fun inspectEmptyPathStat(
        ctx: InspectedNotifContext,
        classifierConfig: FdClassifierConfig,
        descendant: DescendantProcessRecord?,
        remoteInspector: DescendantProcessInspector?,
    ): FdDescriptorTable.ObservedFdMetadataResult? =
        if (descendant != null && remoteInspector != null) {
            val statFd = ctx.args.getOrElse(0) { -1L }.toInt()
            if (statFd >= 0) remoteInspector.inspectRemoteFd(descendant.tgid, ctx.tid, statFd, classifierConfig, null) else null
        } else {
            GrantedDescriptorSupport.inspectEmptyPathStatFd(ctx, classifierConfig)
        }

    private fun inspectSingleFdOperand(
        ctx: InspectedNotifContext,
        classifierConfig: FdClassifierConfig,
        descendant: DescendantProcessRecord?,
        remoteInspector: DescendantProcessInspector?,
    ): FdDescriptorTable.ObservedFdMetadataResult? {
        val fd = BlindSpotRules.fdArgFor(ctx.syscall, ctx.args)
        val connectTarget =
            if (shouldReadConnectTarget(ctx.syscall)) {
                NativeArena.ofConfined().use { arena ->
                    with(arena) { ctx.payloadReader.readSocketTarget(Tid(ctx.tid), ctx.syscall, ctx.args) }
                }
            } else {
                null
            }
        return if (descendant != null && remoteInspector != null) {
            remoteInspector.inspectRemoteFd(descendant.tgid, ctx.tid, fd, classifierConfig, connectTarget)
        } else {
            ctx.fdTable.inspect(fd, classifierConfig, connectTarget, cacheObservedTarget = ctx.syscall != Syscall.BIND)
        }
    }
}
