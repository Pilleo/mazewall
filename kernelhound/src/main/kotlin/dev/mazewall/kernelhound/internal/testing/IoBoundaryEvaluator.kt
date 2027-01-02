@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelViolation
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.ScopedBillOfBehavior
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.api.ViolationThread
import dev.mazewall.kernelhound.api.ViolationTiming
import dev.mazewall.kernelhound.spi.KernelHoundBridgeSpi
import dev.mazewall.kernelhound.spi.ObservationSink
import dev.mazewall.platform.syscall.Syscall
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Pure decision engine for Features 1 & 2 (`assertIoBoundary`): DB `WRITE -> READ` roundtrips,
 * external network/DNS/disk boundaries, Loom-safe concurrent FD sharing, orphan async I/O, and FD leaks.
 */
internal class IoBoundaryEvaluator(
    private val spec: IoBoundarySpec,
    internal val observationSink: ObservationSink? = null,
    internal val descendantInspector: DescendantProcessInspector? = null,
    private val scopeId: Long = 0L,
    internal val resilienceRecorder: ResilienceSuiteRecorder? = ResilienceSuiteRecorder.activeOrNull,
    private val isOwnerTaskActive: (Long) -> Boolean = { true },
) {
    private val allowedReadOnlyPrefixList: List<String> = spec.allowedReadOnlyPathPrefixes.toList()
    private val allowedReadWritePrefixList: List<String> = spec.allowedReadWritePathPrefixes.toList()
    private val combinedReadPrefixList: List<String> = (allowedReadOnlyPrefixList + allowedReadWritePrefixList).distinct()
    private val fdOriginTracker: FdOriginTracker? = if (spec.forbidFdLeaks) FdOriginTracker() else null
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
        observationSink?.record(KernelHoundBridgeSpi.toObservedEvent(obs))
        resilienceRecorder?.recordObservation(scopeId, obs)
        recordScopedSyscallState(obs, roles, fdKeys)
        val writeLike = isObsWriteLike(obs)
        val escapeMemo = createEscapeMemoIfNeeded()
        evaluateDns(obs, roles)
        evaluateExternalNetwork(obs, roles)
        evaluateDiskIo(obs, roles, writeLike, escapeMemo)
        evaluateMmap(obs, roles, writeLike)
        for (effect in IoBoundaryEffectRules.evaluate(obs, roles, writeLike, spec, escapeMemo)) {
            recordViolation(obs, effect.rule, effect.detail, effect.fdMetaOverride ?: obs.fdMeta)
        }
        for (role in roles) {
            if (role.meta.kind == FdKind.DB_SOCKET) {
                evaluateDbSocket(obs, role, socketIdentityKey(role.meta))
            }
        }
    }

    private fun recordScopedSyscallState(
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
        fdKeys: List<Long>,
    ) {
        val notifId = obs.eventMeta.notifId
        if (fdKeys.isNotEmpty()) {
            if (notifId > 0L) pendingState(notifId).touchedFdKeys.addAll(fdKeys) else touchedFds.addAll(fdKeys)
        }
        val stagedOrigins = fdOriginTracker?.captureIfNew(obs, roles).orEmpty()
        if (stagedOrigins.isNotEmpty()) {
            if (notifId > 0L) pendingState(notifId).fdOrigins.addAll(stagedOrigins) else fdOriginTracker?.commit(stagedOrigins)
        }
    }

    private fun createEscapeMemoIfNeeded(): MutableMap<PathEscapeMemoKey, Boolean>? =
        if (allowedReadOnlyPrefixList.isNotEmpty() || allowedReadWritePrefixList.isNotEmpty()) {
            HashMap()
        } else {
            null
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
                            isUnreadableRemoteFd = obs.eventMeta.effectMeta.hasUnreadableRemoteFd,
                        ),
                    )
                }.orEmpty()

    private fun evaluateMmap(
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
        writeLike: Boolean,
    ) {
        if (obs.syscall != Syscall.MMAP || spec.allowFileBackedMmap) return
        if (isExemptDescendantRuntimeRead(obs, roles, writeLike)) return
        val path = obs.pathOperand ?: obs.fdMeta?.path
        if (!IoBoundaryDiskFilter.isAllowedMmap(
                obs,
                path,
                allowedReadOnlyPrefixList,
                allowedReadWritePrefixList,
                spec.allowedGrantedDescriptors,
                allowIoUring = spec.allowIoUring,
            )
        ) {
            recordViolation(obs, ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP, "File-backed mmap(2) on ${path ?: "<unreadable-path>"}")
        }
    }

    internal fun recordIoUringBypass(obs: IoSyscallObservation) {
        if (!obs.afterScopeClose && obs.isScopeAffiliated) {
            observationSink?.record(KernelHoundBridgeSpi.toObservedEvent(obs))
            resilienceRecorder?.recordObservation(scopeId, obs)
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
        val rec = resilienceRecorder ?: return
        for (violation in found) {
            rec.recordViolation(scopeId, violation)
        }
    }

    fun onCommit(
        notifId: Long,
        valid: Boolean,
        abortedByFault: Boolean = false,
    ) {
        observationSink?.onCommit(notifId, valid, abortedByFault)
        resilienceRecorder?.onCommit(notifId, valid, abortedByFault)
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
            val rec = resilienceRecorder
            if (rec != null) {
                for (violation in staged.violations) {
                    rec.recordViolation(scopeId, violation)
                }
            }
            if (!abortedByFault && staged.fdOrigins.isNotEmpty()) {
                fdOriginTracker?.commit(staged.fdOrigins)
            }
        }
    }

    fun onInspectionExpired(
        notifId: Long,
        tid: Int = 0,
        syscallNr: Int = -1,
        syscallName: String? = null,
    ) {
        observationSink?.onInspectionExpired(notifId)
        resilienceRecorder?.onInspectionExpired(notifId)
        val staged = pendingByNotif.remove(notifId)
        for (commit in staged?.dbCommits?.values.orEmpty()) {
            if (commit.trackedInFlight) socketStates[commit.fdKey]?.decrementInFlight()
        }
        val violation = buildInspectionExpiredViolation(notifId, tid, syscallNr, syscallName)
        violations.add(violation)
        resilienceRecorder?.recordViolation(scopeId, violation)
    }

    internal fun hasPending(notifId: Long): Boolean =
        notifId > 0L &&
            (
                pendingByNotif.containsKey(notifId) ||
                    observationSink?.hasPending(notifId) == true ||
                    resilienceRecorder?.hasPending(notifId) == true
            )

    private fun pendingState(notifId: Long): PendingNotifState = pendingByNotif.computeIfAbsent(notifId) { PendingNotifState() }

    fun isTouchedFd(fdMeta: ObservedFdMetadata?): Boolean = fdMeta != null && socketIdentityKey(fdMeta) in touchedFds

    fun totalDbRoundtrips(): Int = socketStates.values.sumOf { it.snapshotRoundtrips() }

    fun violations(): List<KernelViolation> = violations.toList()

    fun finalizeScope(
        tcpBytesDelta: Long,
        beforeDescriptors: Set<DescriptorKey>,
        afterDescriptors: Set<DescriptorKey>,
        unmeasurableByteReasons: List<String> = emptyList(),
        leakedFdMetadata: Map<DescriptorKey, ObservedFdMetadata> = emptyMap(),
        leakedThreads: List<LeakedThreadInfo> = emptyList(),
        leakedNativeTasks: List<NativeTaskEntry> = emptyList(),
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
            reportLeakedDescriptors(beforeDescriptors, afterDescriptors, leakedFdMetadata)
        }
        leakedThreads
            .takeIf { spec.forbidThreadLeaks }
            ?.forEach { info ->
                val violation = ThreadLeakSnapshot.buildLeakViolation(info, spec.scopeName)
                violations.add(violation)
                resilienceRecorder?.recordViolation(scopeId, violation)
            }
        NativeTaskSnapshot
            .buildLeakViolations(
                enabled = spec.forbidNativeThreadLeaks,
                leakedNative = leakedNativeTasks,
                leakedPlatformThreads = leakedThreads.takeIf { spec.forbidThreadLeaks }.orEmpty(),
                scopeName = spec.scopeName,
            ).forEach { violation ->
                violations.add(violation)
                resilienceRecorder?.recordViolation(scopeId, violation)
            }
        if (spec.forbidOrphanedSubprocesses && descendantInspector != null) {
            for (orphan in descendantInspector.findLiveOrphans()) {
                val violation = DescendantProcessInspector.buildOrphanedViolation(orphan, spec.scopeName)
                violations.add(violation)
                resilienceRecorder?.recordViolation(scopeId, violation)
            }
        }
        resilienceRecorder?.recordScopeClose(scopeId, spec.scopeName)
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
            if (role.isUnreadableRemoteFd) {
                val target = role.meta.path ?: "fd=${role.meta.fd}"
                recordViolation(obs, ViolationRule.FORBID_EXTERNAL_NETWORK, "External network check failed closed on $target", role.meta)
            } else if (role.meta.kind == FdKind.EXTERNAL_NETWORK_SOCKET) {
                val peer = role.meta.peer?.toString() ?: "unconnected"
                recordViolation(obs, ViolationRule.FORBID_EXTERNAL_NETWORK, "External network access to $peer", role.meta)
            }
        }
    }

    private fun evaluateDiskIo(
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
        writeLike: Boolean,
        escapeMemo: MutableMap<PathEscapeMemoKey, Boolean>?,
    ) {
        if (!spec.forbidDiskIo) return
        if (isExemptDescendantRuntimeRead(obs, roles, writeLike)) return
        val hit =
            IoBoundaryDiskFilter.findDiskIoViolation(
                obs = obs,
                roles = roles,
                writeLike = writeLike,
                spec = spec,
                allowedReadOnlyPrefixes = allowedReadOnlyPrefixList,
                allowedReadWritePrefixes = allowedReadWritePrefixList,
                escapeMemo = escapeMemo,
                combinedReadPrefixes = combinedReadPrefixList,
            )
        if (hit != null) {
            recordViolation(obs, ViolationRule.FORBID_DISK_IO, hit.first, hit.second)
        }
    }

    private fun isExemptDescendantRuntimeRead(
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
        writeLike: Boolean,
    ): Boolean = IoBoundaryCompanionInspection.isExemptDescendantRuntimeRead(spec, descendantInspector, obs, roles, writeLike)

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
        leakedFdMetadata: Map<DescriptorKey, ObservedFdMetadata>,
    ) {
        val leaked = after - before
        val tracker = fdOriginTracker
        for (key in leaked) {
            if (tracker != null) {
                val violation = tracker.buildLeakViolation(key, leakedFdMetadata[key])
                violations.add(violation)
                resilienceRecorder?.recordViolation(scopeId, violation)
            } else {
                val desc = key.linkTarget ?: "ino=${key.ino}"
                addSyntheticViolation(ViolationRule.FD_LEAK_DETECTED, "Descriptor fd=${key.fd} ($desc) remained open after scope closed")
            }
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
            resilienceRecorder?.recordViolation(scopeId, violation)
        }
    }

    private fun addSyntheticViolation(
        rule: ViolationRule,
        detail: String,
    ) {
        val violation = buildSyntheticScopeViolation(rule, detail)
        violations.add(violation)
        resilienceRecorder?.recordViolation(scopeId, violation)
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
        val fdOrigins: MutableList<StagedFdOrigin> = CopyOnWriteArrayList(),
    )

    internal companion object {
        internal fun shouldReadConnectTarget(syscall: Syscall): Boolean = IoBoundaryCompanionInspection.shouldReadConnectTarget(syscall)

        fun <T> execute(
            spec: IoBoundarySpec,
            observationSink: ObservationSink? = null,
            block: () -> T,
        ): T = IoBoundaryCompanionInspection.execute(spec, observationSink, block)

        fun <T> executeWithSink(
            spec: IoBoundarySpec,
            observationSink: ObservationSink,
            block: () -> T,
        ): T = IoBoundaryCompanionInspection.execute(spec, observationSink, block)

        fun <T> executeObserved(
            spec: IoBoundarySpec,
            observationSink: ObservationSink? = null,
            block: () -> T,
        ): dev.mazewall.kernelhound.api.IoBoundaryReport<T> = IoBoundaryCompanionInspection.executeObserved(spec, observationSink, block)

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
        ): dev.mazewall.kernelhound.api.ScopeHandle? = IoBoundaryCompanionInspection.openLayer1HandleIfNeeded(spec, gate, begin)

        internal fun createHandler(
            scopeId: Long,
            classifierConfig: FdClassifierConfig,
            evaluator: IoBoundaryEvaluator,
            spec: IoBoundarySpec,
            startNanos: AtomicLong,
            afterClose: AtomicBoolean,
            closeNanos: AtomicLong = AtomicLong(0L),
        ): InspectedNotifHandler = IoBoundaryCompanionInspection.createHandler(scopeId, classifierConfig, evaluator, spec, startNanos, afterClose, closeNanos)

        internal fun finishTcpScope(
            handle: dev.mazewall.kernelhound.api.ScopeHandle?,
            dbPorts: Set<Int>,
        ): TcpScopeAccounting = IoBoundaryCompanionInspection.finishTcpScope(handle, dbPorts)

        internal fun accountTcpBill(
            bill: ScopedBillOfBehavior,
            dbPorts: Set<Int>,
        ): TcpScopeAccounting = IoBoundaryCompanionInspection.accountTcpBill(bill, dbPorts)

        internal fun inspectAndEvaluate(
            ctx: InspectedNotifContext,
            scopeId: Long,
            classifierConfig: FdClassifierConfig,
            evaluator: IoBoundaryEvaluator,
            spec: IoBoundarySpec,
            startNanos: AtomicLong,
            afterClose: Boolean,
            closeNanos: AtomicLong = AtomicLong(0L),
        ) = IoBoundaryCompanionInspection.inspectAndEvaluate(ctx, scopeId, classifierConfig, evaluator, spec, startNanos, afterClose, closeNanos)

        internal fun computeOffsetMillis(
            startNanos: AtomicLong,
            closeNanos: AtomicLong,
            afterClose: Boolean,
            nowNanos: Long = System.nanoTime(),
        ): Double = IoBoundaryCompanionInspection.computeOffsetMillis(startNanos, closeNanos, afterClose, nowNanos)
    }
}
