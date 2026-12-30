@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.testing.internal.testing

import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Syscall
import io.mazewall.testing.api.FdKind
import io.mazewall.testing.api.IoBoundarySpec
import io.mazewall.testing.api.KernelViolation
import io.mazewall.testing.api.MazewallAssertionError
import io.mazewall.testing.api.ObservedFdMetadata
import io.mazewall.testing.api.ScopeOptions
import io.mazewall.testing.api.ScopedBillOfBehavior
import io.mazewall.testing.api.ViolationRule
import io.mazewall.testing.api.ViolationThread
import io.mazewall.testing.api.ViolationTiming
import io.mazewall.testing.internal.sbob.TestObservationRecorder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Pure decision engine for Features 1 & 2 (`assertIoBoundary`): DB `WRITE -> READ` roundtrips,
 * external network/DNS/disk boundaries, Loom-safe concurrent FD sharing, orphan async I/O, and FD leaks.
 */
internal class IoBoundaryEvaluator(
    private val spec: IoBoundarySpec,
    internal val observationRecorder: TestObservationRecorder? = null,
    private val isOwnerTaskActive: (Long) -> Boolean = { true },
) {
    private val allowedReadOnlyPrefixList: List<String> = spec.allowedReadOnlyPathPrefixes.toList()
    private val allowedReadWritePrefixList: List<String> = spec.allowedReadWritePathPrefixes.toList()
    private val socketStates = ConcurrentHashMap<Long, IoSocketState>()
    private val touchedFds = ConcurrentHashMap.newKeySet<Long>()
    private val committedDbSocketKeys = ConcurrentHashMap.newKeySet<Long>()
    private val pendingByNotif = ConcurrentHashMap<Long, PendingNotifState>()
    private val violations = CopyOnWriteArrayList<KernelViolation>()

    fun evaluateSyscall(obs: IoSyscallObservation) {
        val roles = resolvedFdRoles(obs)
        val fdKeys = roles.map { socketIdentityKey(it.meta) }
        if (obs.afterScopeClose) {
            evaluateOrphan(obs, roles, fdKeys)
            return
        }
        if (!obs.isScopeAffiliated) return
        observationRecorder?.record(obs)
        if (fdKeys.isNotEmpty()) {
            if (obs.eventMeta.notifId > 0L) {
                pendingState(obs.eventMeta.notifId).touchedFdKeys.addAll(fdKeys)
            } else {
                touchedFds.addAll(fdKeys)
            }
        }
        evaluateDns(obs, roles)
        evaluateExternalNetwork(obs, roles)
        evaluateDiskIo(obs, roles)
        evaluateMmap(obs)
        val writeLike = isObsWriteLike(obs)
        for (effect in IoBoundaryEffectRules.evaluate(obs, roles, writeLike, spec)) {
            recordViolation(obs, effect.rule, effect.detail, effect.fdMetaOverride ?: obs.fdMeta)
        }
        for (role in roles) {
            if (role.meta.kind == FdKind.DB_SOCKET) {
                evaluateDbSocket(obs, role, socketIdentityKey(role.meta))
            }
        }
    }

    private fun resolvedFdRoles(obs: IoSyscallObservation): List<ResolvedFdRole> =
        obs.zeroCopyFds
            ?.toRoles()
            ?: obs.fdMeta
                ?.let { meta ->
                    listOf(
                        ResolvedFdRole(
                            meta = meta,
                            isReadRole = TestSyscallCatalog.isReadLike(obs.syscall),
                            isWriteRole = isObsWriteLike(obs),
                        ),
                    )
                }.orEmpty()

    private fun evaluateMmap(obs: IoSyscallObservation) {
        if (obs.syscall != Syscall.MMAP || spec.allowFileBackedMmap) return
        val path = obs.pathOperand ?: obs.fdMeta?.path
        if (!IoBoundaryDiskFilter.isAllowedMmap(obs, path, allowedReadOnlyPrefixList, allowedReadWritePrefixList, spec.allowedGrantedDescriptors)) {
            recordViolation(obs, ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP, "File-backed mmap(2) on ${path ?: "<unreadable-path>"}")
        }
    }

    private fun recordIoUringBypass(obs: IoSyscallObservation) {
        if (!obs.afterScopeClose && obs.isScopeAffiliated) {
            observationRecorder?.record(obs)
        }
        if (spec.allowIoUring) {
            if (obs.afterScopeClose && spec.forbidOrphanedAsyncIo) {
                recordViolation(
                    obs,
                    ViolationRule.ORPHANED_ASYNC_IO,
                    "Unobservable io_uring submission syscall ${obs.syscall.linuxName} issued after scope '${spec.scopeName}' closed",
                )
            }
            return
        }
        val detail =
            if (obs.afterScopeClose) {
                "io_uring submission syscall ${obs.syscall.linuxName} during orphan window after scope '${spec.scopeName}' closed bypasses seccomp_unotify inspection"
            } else {
                "io_uring submission syscall ${obs.syscall.linuxName} bypasses seccomp_unotify inspection"
            }
        recordViolation(obs, ViolationRule.UNOBSERVABLE_IO_URING_BYPASS, detail)
    }

    internal fun recordPreExistingIoUringFds(fds: List<Int>) {
        recordPreExistingIoUringViolations(fds.map(ZeroCopySyscallInspector::preExistingIoUringViolation))
    }

    internal fun recordPreExistingIoUringViolations(found: List<KernelViolation>) {
        violations.addAll(found)
    }

    fun onCommit(
        notifId: Long,
        valid: Boolean,
        abortedByFault: Boolean = false,
    ) {
        observationRecorder?.onCommit(notifId, valid, abortedByFault)
        val staged = pendingByNotif.remove(notifId) ?: return
        for (commit in staged.dbCommits.values) {
            val state = socketStates.computeIfAbsent(commit.fdKey) { IoSocketState() }
            if (commit.trackedInFlight) {
                state.decrementInFlight()
            }
            if (valid && !abortedByFault) {
                committedDbSocketKeys.add(commit.fdKey)
                state.commitAccess(
                    logicalThreadId = commit.logicalThreadId,
                    threadName = commit.threadName,
                    isWriteLike = commit.isWriteLike,
                    isReadLike = commit.isReadLike,
                    isOwnerTaskActive = isOwnerTaskActive,
                )
            }
        }
        if (valid) {
            touchedFds.addAll(staged.touchedFdKeys)
            violations.addAll(staged.violations)
        }
    }

    fun onInspectionExpired(
        notifId: Long,
        tid: Int = 0,
        syscallNr: Int = -1,
        syscallName: String? = null,
    ) {
        observationRecorder?.onInspectionExpired(notifId)
        val staged = pendingByNotif.remove(notifId)
        for (commit in staged?.dbCommits?.values.orEmpty()) {
            if (commit.trackedInFlight) socketStates[commit.fdKey]?.decrementInFlight()
        }
        violations.add(buildInspectionExpiredViolation(notifId, tid, syscallNr, syscallName))
    }

    internal fun hasPending(notifId: Long): Boolean = notifId > 0L && (pendingByNotif.containsKey(notifId) || observationRecorder?.hasPending(notifId) == true)

    private fun pendingState(notifId: Long): PendingNotifState = pendingByNotif.computeIfAbsent(notifId) { PendingNotifState() }

    fun isTouchedFd(fdMeta: ObservedFdMetadata?): Boolean = fdMeta != null && socketIdentityKey(fdMeta) in touchedFds

    fun totalDbRoundtrips(): Int = socketStates.values.sumOf { it.snapshotRoundtrips() }

    fun violations(): List<KernelViolation> = violations.toList()

    fun finalizeScope(
        tcpBytesDelta: Long,
        beforeDescriptors: Set<DescriptorKey>,
        afterDescriptors: Set<DescriptorKey>,
        unmeasurableByteReasons: List<String> = emptyList(),
    ) {
        val totalRt = totalDbRoundtrips()
        val rtLimit = spec.maxDbRoundtrips
        if (rtLimit != null && totalRt > rtLimit) {
            addSyntheticViolation(
                ViolationRule.MAX_DB_ROUNDTRIPS_EXCEEDED,
                "Observed $totalRt DB roundtrip(s), exceeding limit $rtLimit",
            )
        }
        val bytesLimit = spec.maxDbBytesTransferred
        if (bytesLimit != null) {
            for (reason in unmeasurableByteReasons) {
                addSyntheticViolation(ViolationRule.MAX_DB_BYTES_EXCEEDED, reason)
            }
            if (tcpBytesDelta > bytesLimit) {
                addSyntheticViolation(
                    ViolationRule.MAX_DB_BYTES_EXCEEDED,
                    "Observed $tcpBytesDelta DB TCP byte(s) transferred, exceeding limit $bytesLimit",
                )
            }
        }
        if (spec.forbidFdLeaks) {
            reportLeakedDescriptors(beforeDescriptors, afterDescriptors)
        }
    }

    private fun evaluateOrphan(
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
        fdKeys: List<Long>,
    ) {
        if (!spec.forbidOrphanedAsyncIo) return
        val related = obs.isScopeAffiliated || fdKeys.any { it in touchedFds }
        if (!related) return
        val offending = findOrphanOffendingFd(obs, roles)
        val pathHit = offending == null && hasOrphanPathTarget(obs)
        if (offending != null || pathHit) {
            val writeLike = isObsWriteLike(obs)
            val path =
                when {
                    offending != null -> obs.pathOperand ?: obs.secondaryPathOperand
                    isNetworkOrAppDiskKind(FdDescriptorTable.classifyFilePath(obs.pathOperand), writeLike) -> obs.pathOperand
                    else -> obs.secondaryPathOperand ?: obs.pathOperand
                }
            val target = ViolationDiagnostics.formatFdTarget(offending ?: obs.fdMeta, path)
            val detail =
                if (target != null) {
                    "I/O issued after scope '${spec.scopeName}' closed ($target)"
                } else {
                    "I/O issued after scope '${spec.scopeName}' closed"
                }
            recordViolation(obs, ViolationRule.ORPHANED_ASYNC_IO, detail, offending ?: obs.fdMeta)
        }
    }

    private fun findOrphanOffendingFd(
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
    ): ObservedFdMetadata? =
        roles
            .firstOrNull { role ->
                isNetworkOrAppDiskKind(ZeroCopySyscallInspector.classifyDiskFdKind(obs.syscall, role.meta), role.isWriteRole)
            }?.meta

    private fun hasOrphanPathTarget(obs: IoSyscallObservation): Boolean {
        if (obs.syscall in ZeroCopySyscallInspector.PROCESS_EXEC_SYSCALLS) return false
        val isPath = obs.syscall in ZeroCopySyscallInspector.PATH_DISK_SYSCALLS || obs.pathOperand != null
        if (!isPath) return false
        val writeLike = isObsWriteLike(obs)
        return isNetworkOrAppDiskKind(FdDescriptorTable.classifyFilePath(obs.pathOperand), writeLike) ||
            (obs.syscall in ZeroCopySyscallInspector.DUAL_PATH_DISK_SYSCALLS && obs.secondaryPathOperand == null) ||
            (obs.secondaryPathOperand != null && isNetworkOrAppDiskKind(FdDescriptorTable.classifyFilePath(obs.secondaryPathOperand), writeLike))
    }

    private fun isNetworkOrAppDiskKind(
        kind: FdKind?,
        isWriteLike: Boolean,
    ): Boolean =
        when (kind) {
            FdKind.DB_SOCKET,
            FdKind.DNS_SOCKET,
            FdKind.EXTERNAL_NETWORK_SOCKET,
            FdKind.REGULAR_FILE_TEMP,
            FdKind.REGULAR_FILE_APP,
            FdKind.REGULAR_FILE_ETC_RESOLVER,
            -> true
            FdKind.REGULAR_FILE_CLASSPATH -> !spec.ignoreClasspathJars || isWriteLike
            FdKind.EVENT_LOOP_SELECTOR, FdKind.OTHER, null -> false
        }

    private fun evaluateDns(
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
    ) {
        if (!spec.forbidDnsLookups) return
        val dnsFd =
            roles
                .firstOrNull { role ->
                    role.meta.kind == FdKind.DNS_SOCKET || role.meta.kind == FdKind.REGULAR_FILE_ETC_RESOLVER
                }?.meta
        val primaryDns = obs.pathOperand?.takeIf { FdDescriptorTable.classifyFilePath(it) == FdKind.REGULAR_FILE_ETC_RESOLVER }
        val secondaryDns = obs.secondaryPathOperand?.takeIf { FdDescriptorTable.classifyFilePath(it) == FdKind.REGULAR_FILE_ETC_RESOLVER }
        if (dnsFd != null || primaryDns != null || secondaryDns != null) {
            val target = primaryDns ?: secondaryDns ?: dnsFd?.peer?.toString() ?: dnsFd?.path.orEmpty()
            recordViolation(obs, ViolationRule.FORBID_DNS_LOOKUP, "DNS lookup via $target", dnsFd ?: obs.fdMeta)
        }
    }

    private fun evaluateExternalNetwork(
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
    ) {
        if (!spec.forbidExternalNetwork || obs.syscall !in ZeroCopySyscallInspector.BASE_NETWORK_IO_SYSCALLS) return
        for (role in roles) {
            if (role.meta.kind == FdKind.EXTERNAL_NETWORK_SOCKET) {
                val peer = role.meta.peer?.toString() ?: "unconnected"
                recordViolation(obs, ViolationRule.FORBID_EXTERNAL_NETWORK, "External network access to $peer", role.meta)
            }
        }
    }

    private fun evaluateDiskIo(
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
    ) {
        if (!spec.forbidDiskIo) return
        val hit =
            IoBoundaryDiskFilter.findDiskIoViolation(
                obs,
                roles,
                isObsWriteLike(obs),
                spec,
                allowedReadOnlyPrefixList,
                allowedReadWritePrefixList,
            )
        if (hit != null) {
            recordViolation(obs, ViolationRule.FORBID_DISK_IO, hit.first, hit.second)
        }
    }

    private fun isObsWriteLike(obs: IoSyscallObservation): Boolean =
        obs.eventMeta.hasPathWriteIntent ||
            TestSyscallCatalog.isWriteLike(obs.syscall) ||
            obs.syscall in ZeroCopySyscallInspector.DISK_WRITE_SYSCALLS

    private fun evaluateDbSocket(
        obs: IoSyscallObservation,
        role: ResolvedFdRole,
        fdKey: Long,
    ) {
        val state = socketStates.computeIfAbsent(fdKey) { IoSocketState() }
        val notifId = obs.eventMeta.notifId
        val isWriteLike = role.isWriteRole
        val isReadLike = role.isReadRole
        val socketLimit = spec.maxActiveDbSockets
        if (socketLimit != null && fdKey !in committedDbSocketKeys && committedDbSocketKeys.size >= socketLimit) {
            recordViolation(
                obs,
                ViolationRule.MAX_ACTIVE_DB_SOCKETS_EXCEEDED,
                "Observed distinct DB socket #${committedDbSocketKeys.size + 1} (limit=$socketLimit)",
                role.meta,
            )
        }
        val sharingViolation =
            if (notifId > 0L) {
                val staged = pendingState(notifId)
                val existing = staged.dbCommits[fdKey]
                val shouldTrack = existing == null
                staged.dbCommits[fdKey] =
                    existing?.mergeRoles(isWriteLike, isReadLike)
                        ?: PendingDbCommit(
                            fdKey = fdKey,
                            logicalThreadId = obs.correlation.logicalThreadId,
                            threadName = obs.correlation.threadName,
                            isWriteLike = isWriteLike,
                            isReadLike = isReadLike,
                            trackedInFlight = true,
                        )
                state.enterInFlightAndCheckSharing(
                    logicalThreadId = obs.correlation.logicalThreadId,
                    threadName = obs.correlation.threadName,
                    concurrentInFlight = obs.concurrentInFlight,
                    checkSharing = spec.forbidConcurrentFdSharing,
                    trackInFlight = shouldTrack,
                    isOwnerTaskActive = isOwnerTaskActive,
                )
            } else {
                committedDbSocketKeys.add(fdKey)
                state.recordAccess(
                    logicalThreadId = obs.correlation.logicalThreadId,
                    threadName = obs.correlation.threadName,
                    isWriteLike = isWriteLike,
                    isReadLike = isReadLike,
                    concurrentInFlight = obs.concurrentInFlight,
                    checkSharing = spec.forbidConcurrentFdSharing,
                    trackInFlight = false,
                    isOwnerTaskActive = isOwnerTaskActive,
                )
            }
        if (sharingViolation != null) {
            recordViolation(obs, ViolationRule.CONCURRENT_FD_SHARING, sharingViolation, role.meta)
        }
    }

    private fun reportLeakedDescriptors(
        before: Set<DescriptorKey>,
        after: Set<DescriptorKey>,
    ) {
        val leaked = after - before
        for (key in leaked) {
            val desc = key.linkTarget ?: "ino=${key.ino}"
            addSyntheticViolation(ViolationRule.FD_LEAK_DETECTED, "Descriptor fd=${key.fd} ($desc) remained open after scope closed")
        }
    }

    private fun recordViolation(
        obs: IoSyscallObservation,
        rule: ViolationRule,
        detail: String,
        fdMetaOverride: ObservedFdMetadata? = obs.fdMeta,
    ) {
        val violation =
            KernelViolation(
                rule = rule,
                syscallName = obs.syscall.linuxName,
                syscallNumber = obs.syscallNumber,
                thread =
                    ViolationThread(
                        tid = obs.eventMeta.tid,
                        logicalThreadId = obs.correlation.logicalThreadId,
                        threadName = obs.correlation.threadName,
                        isVirtualThread = obs.correlation.isVirtual,
                    ),
                timing = ViolationTiming(obs.offsetMillis, obs.afterScopeClose),
                fdMetadata = fdMetaOverride,
                detail = detail,
                stackTrace = obs.eventMeta.stackProvider?.invoke() ?: obs.correlation.stackTrace,
            )
        if (obs.eventMeta.notifId > 0L) {
            pendingState(obs.eventMeta.notifId).violations.add(violation)
        } else {
            violations.add(violation)
        }
    }

    private fun addSyntheticViolation(
        rule: ViolationRule,
        detail: String,
    ) {
        violations.add(buildSyntheticScopeViolation(rule, detail))
    }

    private fun socketIdentityKey(meta: ObservedFdMetadata): Long =
        when {
            meta.soCookie != 0L -> meta.soCookie
            meta.inode != 0L -> meta.inode
            else -> meta.fd.toLong()
        }

    private class PendingNotifState(
        val violations: MutableList<KernelViolation> = CopyOnWriteArrayList(),
        val touchedFdKeys: MutableSet<Long> = ConcurrentHashMap.newKeySet(),
        val dbCommits: MutableMap<Long, PendingDbCommit> = ConcurrentHashMap(),
    )

    internal companion object {
        internal fun shouldReadConnectTarget(syscall: Syscall): Boolean =
            syscall == Syscall.CONNECT ||
                syscall == Syscall.BIND ||
                syscall == Syscall.SENDTO ||
                syscall == Syscall.SENDMSG ||
                syscall == Syscall.SENDMMSG

        private val FD_ARG_SYSCALLS =
            ZeroCopySyscallInspector.BASE_NETWORK_IO_SYSCALLS +
                ZeroCopySyscallInspector.FD_DISK_SYSCALLS +
                setOf(Syscall.BIND, Syscall.LISTEN)

        fun <T> execute(
            spec: IoBoundarySpec,
            observationRecorder: TestObservationRecorder? = null,
            block: () -> T,
        ): T {
            val classifierConfig = FdClassifierConfig(spec.dbPorts, spec.dbUnixPrefixes)
            val afterClose = AtomicBoolean(false)
            val startNanos = AtomicLong(0L)
            val closeNanos = AtomicLong(0L)
            return ActiveTaskRegistry.runInScope { scopeId ->
                val evaluator =
                    IoBoundaryEvaluator(
                        spec = spec,
                        isOwnerTaskActive = { ownerId ->
                            ActiveTaskRegistry.isLogicalThreadActiveInScope(scopeId, ownerId)
                        },
                        observationRecorder = observationRecorder,
                    )
                if (!spec.allowIoUring) {
                    evaluator.recordPreExistingIoUringViolations(ZeroCopySyscallInspector.scanPreExistingIoUringViolations())
                }
                val layer1Handle = openLayer1HandleIfNeeded(spec)
                val handler = createHandler(scopeId, classifierConfig, evaluator, spec, startNanos, afterClose, closeNanos)
                try {
                    val outcome = runWithSnapshots(spec, handler, afterClose, startNanos, closeNanos, block)
                    val tcpAccounting = finishTcpScope(layer1Handle, spec.dbPorts)
                    evaluator.finalizeScope(
                        tcpBytesDelta = tcpAccounting.bytesDelta,
                        beforeDescriptors = outcome.beforeFds,
                        afterDescriptors = outcome.afterFds,
                        unmeasurableByteReasons = tcpAccounting.unmeasurableReasons,
                    )
                    val recorded = evaluator.violations()
                    if (recorded.isNotEmpty()) {
                        throw MazewallAssertionError(spec.scopeName, recorded)
                    }
                    outcome.value
                } finally {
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
        )

        internal fun openLayer1HandleIfNeeded(
            spec: IoBoundarySpec,
            gate: () -> Boolean = { TestProfilerRuntime.checkLayer1ByteBudgetGate(spec.onUnsupportedPlatform) },
            begin: () -> io.mazewall.testing.api.ScopeHandle = {
                io.mazewall.testing.internal.scoped.ScopedBehaviorRunner.beginScope(
                    spec.scopeName,
                    ScopeOptions.builder().excludeInJvmListeningSockets(false).build(),
                    captureJfrAttribution = false,
                )
            },
        ): io.mazewall.testing.api.ScopeHandle? = IoBoundaryLayer1Bridge.openHandleIfNeeded(spec, gate, begin)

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
                    // Ensure the persistent supervisor session socket is already open before taking the baseline snapshot.
                    TestProfilerRuntime.snapshotLiveDescriptors(ensureSession = true)
                } else {
                    emptySet()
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
            val afterFds =
                if (spec.forbidFdLeaks) {
                    TestProfilerRuntime.snapshotLiveDescriptors()
                } else {
                    emptySet()
                }
            return ScopeRunOutcome(value, beforeFds, afterFds)
        }

        internal fun finishTcpScope(
            handle: io.mazewall.testing.api.ScopeHandle?,
            dbPorts: Set<Int>,
        ): TcpScopeAccounting = IoBoundaryLayer1Bridge.finishTcpScope(handle, dbPorts)

        internal fun accountTcpBill(
            bill: ScopedBillOfBehavior,
            dbPorts: Set<Int>,
        ): TcpScopeAccounting = IoBoundaryLayer1Bridge.accountTcpBill(bill, dbPorts)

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
            val offsetMillis = computeOffsetMillis(startNanos, closeNanos, afterClose)
            if (BlindSpotRules.isIoUringSubmission(ctx.syscall, ctx.args)) {
                recordIoUringIfApplicable(ctx, initialCorr, evaluator, spec, offsetMillis, afterClose, isAffiliated)
                return
            }
            val captureObservations = evaluator.observationRecorder != null
            val isExec = ctx.syscall in ZeroCopySyscallInspector.PROCESS_EXEC_SYSCALLS
            val zeroCopyFds = ZeroCopySyscallInspector.inspectZeroCopyIfApplicable(ctx, classifierConfig)
            val fdResult = if (zeroCopyFds == null) inspectFdResultForNotif(ctx, classifierConfig, spec) else null
            val fdMeta = zeroCopyFds?.primaryMeta() ?: fdResult?.toPublic()
            val externalChildExec = isExternalChildExec(isExec, afterClose, isAffiliated, spec, ctx.tid, captureObservations)
            val shouldInspect =
                isAffiliated ||
                    isTouchedInOrphan(afterClose, zeroCopyFds, fdMeta, evaluator) ||
                    externalChildExec
            if (!shouldInspect) return
            val observation =
                IoBoundaryEffectRules.buildObservation(
                    IoBoundaryEffectRules.ObservationBuildContext(
                        ctx = ctx,
                        spec = spec,
                        initialCorr = initialCorr,
                        offsetMillis = offsetMillis,
                        afterClose = afterClose,
                        isAffiliated = isAffiliated || externalChildExec,
                        externalChildExec = externalChildExec,
                        isExec = isExec,
                        zeroCopyFds = zeroCopyFds,
                        fdResult = fdResult,
                        fdMeta = fdMeta,
                        captureObservations = captureObservations,
                    ),
                    if (externalChildExec) {
                        { emptyList() }
                    } else {
                        lazyStackProvider(ctx, spec, initialCorr, forceCapture = captureObservations)
                    },
                )
            evaluator.evaluateSyscall(observation)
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
        ): Boolean =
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
        ) {
            if (afterClose && (!isAffiliated || (!spec.forbidOrphanedAsyncIo && spec.allowIoUring))) return
            val captureObservations = evaluator.observationRecorder != null
            evaluator.recordIoUringBypass(
                IoSyscallObservation(
                    syscall = ctx.syscall,
                    syscallNumber = ctx.syscallNumber,
                    fdMeta = null,
                    pathOperand = null,
                    correlation = initialCorr,
                    offsetMillis = offsetMillis,
                    afterScopeClose = afterClose,
                    isScopeAffiliated = if (afterClose) isAffiliated else true,
                    eventMeta =
                        IoEventMeta(
                            tid = ctx.tid,
                            notifId = ctx.notifId,
                            stackProvider = lazyStackProvider(ctx, spec, initialCorr, forceCapture = captureObservations),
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
        ): FdDescriptorTable.ObservedFdMetadataResult? {
            if (spec.allowedGrantedDescriptors.isNotEmpty() && GrantedDescriptorSupport.isEmptyPathStatSyscall(ctx.syscall, ctx.args)) {
                return GrantedDescriptorSupport.inspectEmptyPathStatFd(ctx, classifierConfig)
            }
            if (ctx.syscall != Syscall.MMAP && ctx.syscall !in FD_ARG_SYSCALLS && !IoBoundaryEffectRules.shouldInspectFd(ctx.syscall)) return null
            val fd = BlindSpotRules.fdArgFor(ctx.syscall, ctx.args)
            val connectTarget =
                if (shouldReadConnectTarget(ctx.syscall)) {
                    NativeArena.ofConfined().use { arena ->
                        with(arena) { ctx.payloadReader.readSocketTarget(Tid(ctx.tid), ctx.syscall, ctx.args) }
                    }
                } else {
                    null
                }
            return ctx.fdTable.inspect(fd, classifierConfig, connectTarget, cacheObservedTarget = ctx.syscall != Syscall.BIND)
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

        private const val NANOS_PER_MILLI = 1_000_000.0
    }
}
