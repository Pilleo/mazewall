@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.KernelViolation
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.api.ViolationThread
import dev.mazewall.kernelhound.api.ViolationTiming
import dev.mazewall.platform.syscall.Syscall
import java.nio.file.InvalidPathException
import java.nio.file.Path
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

internal data class FdOriginRecord(
    val tid: Int,
    val logicalThreadId: Long,
    val threadName: String,
    val isVirtualThread: Boolean,
    val syscallName: String,
    val syscallNumber: Int,
    val offsetMillis: Double,
    val fdMetadata: ObservedFdMetadata?,
    val stackTrace: List<StackTraceElement>,
) {
    fun toViolationThread(): ViolationThread =
        ViolationThread(
            tid = tid,
            logicalThreadId = logicalThreadId,
            threadName = threadName,
            isVirtualThread = isVirtualThread,
        )
}

internal data class StagedFdOrigin(
    val devIno: Pair<Long, Long>?,
    val openPath: String?,
    val isSocketCreate: Boolean,
    val record: FdOriginRecord,
)

/**
 * Captures first-seen origin metadata (thread, syscall, FD metadata, and live Java stack trace)
 * strictly for `forbidFdLeaks` diagnostics, committed only after `SECCOMP_IOCTL_NOTIF_ID_VALID`.
 */
internal class FdOriginTracker {
    private class SocketFallbackState(
        val record: FdOriginRecord,
        val count: Int,
    )

    private val originsByDevIno = ConcurrentHashMap<Pair<Long, Long>, FdOriginRecord>()
    private val fileOpenOriginsByPath = ConcurrentHashMap<String, FdOriginRecord>()
    private val socketFallbackState = AtomicReference<SocketFallbackState?>(null)

    fun captureIfNew(
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
    ): List<StagedFdOrigin> {
        val openPath =
            if (obs.syscall in OPEN_PATH_SYSCALLS) {
                obs.pathOperand?.let(::normalizePathOrSelf)
            } else {
                null
            }
        val needsOpenPath =
            openPath != null &&
                FdDescriptorTable.classifyFilePath(openPath) != FdKind.OTHER &&
                !fileOpenOriginsByPath.containsKey(openPath)
        val isSocketCreate = obs.syscall in SOCKET_CREATE_SYSCALLS
        val untrackedRoles =
            roles.filter { role ->
                val meta = role.meta
                (meta.device != 0L || meta.inode != 0L) &&
                    !originsByDevIno.containsKey(meta.device to meta.inode)
            }
        if (!needsOpenPath && !isSocketCreate && untrackedRoles.isEmpty()) return emptyList()
        val stack = obs.eventMeta.stackProvider
            ?.invoke()
            .orEmpty()
        val out = ArrayList<StagedFdOrigin>(untrackedRoles.size + 1)
        for (role in untrackedRoles) {
            out +=
                StagedFdOrigin(
                    devIno = role.meta.device to role.meta.inode,
                    openPath = null,
                    isSocketCreate = false,
                    record = buildRecord(obs, role.meta, stack),
                )
        }
        if (needsOpenPath || isSocketCreate) {
            out +=
                StagedFdOrigin(
                    devIno = null,
                    openPath = if (needsOpenPath) openPath else null,
                    isSocketCreate = isSocketCreate,
                    record = buildRecord(obs, obs.fdMeta, stack),
                )
        }
        return out
    }

    fun commit(staged: List<StagedFdOrigin>) {
        for (entry in staged) {
            entry.devIno?.let { originsByDevIno.putIfAbsent(it, entry.record) }
            entry.openPath?.let { fileOpenOriginsByPath.putIfAbsent(it, entry.record) }
            if (entry.isSocketCreate) {
                socketFallbackState.updateAndGet { prev ->
                    SocketFallbackState(entry.record, (prev?.count ?: 0) + 1)
                }
            }
        }
    }

    internal fun lookup(key: DescriptorKey): Pair<FdOriginRecord?, Boolean> {
        val byDevIno = if (key.dev != 0L || key.ino != 0L) originsByDevIno[key.dev to key.ino] else null
        val linkTarget = key.linkTarget
        return when {
            byDevIno != null -> byDevIno to false
            linkTarget == null -> null to false
            else -> lookupByLinkTarget(linkTarget)
        }
    }

    private fun lookupByLinkTarget(linkTarget: String): Pair<FdOriginRecord?, Boolean> {
        val byPath = fileOpenOriginsByPath[linkTarget] ?: fileOpenOriginsByPath[normalizePathOrSelf(linkTarget)]
        val socketFallback = if (byPath == null && linkTarget.startsWith(SOCKET_LINK_PREFIX)) socketFallbackState.get() else null
        return when {
            byPath != null -> byPath to false
            socketFallback != null -> socketFallback.record to (socketFallback.count > 1)
            else -> null to false
        }
    }

    fun buildLeakViolation(
        key: DescriptorKey,
        liveMeta: ObservedFdMetadata?,
    ): KernelViolation {
        val (origin, isAmbiguousSocket) = lookup(key)
        val effectiveMeta =
            liveMeta?.takeIf { it.device == key.dev && it.inode == key.ino }
                ?: origin?.fdMetadata?.takeIf { it.device == key.dev && it.inode == key.ino }
        val desc = key.linkTarget ?: "ino=${key.ino}"
        val detail = formatLeakDetail(key.fd, desc, effectiveMeta, origin, isAmbiguousSocket)
        val thread =
            origin?.toViolationThread()
                ?: ViolationThread(tid = 0, logicalThreadId = 0L, threadName = "scope-close", isVirtualThread = false)
        return KernelViolation(
            rule = ViolationRule.FD_LEAK_DETECTED,
            syscallName = origin?.syscallName ?: "scope-close",
            syscallNumber = origin?.syscallNumber ?: SYNTHETIC_SYSCALL_NUMBER,
            thread = thread,
            timing = ViolationTiming(offsetMillis = origin?.offsetMillis ?: 0.0, afterScopeClose = true),
            fdMetadata = effectiveMeta,
            detail = detail,
            stackTrace = origin?.stackTrace.orEmpty(),
        )
    }

    private fun buildRecord(
        obs: IoSyscallObservation,
        meta: ObservedFdMetadata?,
        stack: List<StackTraceElement>,
    ): FdOriginRecord =
        FdOriginRecord(
            tid = obs.eventMeta.tid,
            logicalThreadId = obs.correlation.logicalThreadId,
            threadName = obs.correlation.threadName,
            isVirtualThread = obs.correlation.isVirtual,
            syscallName = obs.syscall.linuxName,
            syscallNumber = obs.syscallNumber,
            offsetMillis = obs.offsetMillis,
            fdMetadata = meta,
            stackTrace = stack,
        )

    private fun formatLeakDetail(
        fd: Int,
        desc: String,
        meta: ObservedFdMetadata?,
        origin: FdOriginRecord?,
        isAmbiguousSocket: Boolean,
    ): String =
        buildString {
            append("Descriptor fd=")
            append(fd)
            append(" (")
            append(desc)
            append(") remained open after scope closed")
            if (meta != null) {
                if (meta.kind != FdKind.OTHER) {
                    append(", kind=")
                    append(meta.kind)
                }
                if (meta.peer != null) {
                    append(", peer=")
                    append(meta.peer)
                }
            }
            if (origin != null) {
                if (isAmbiguousSocket) {
                    append("; most recent socket() creator via ")
                } else {
                    append("; first seen via ")
                }
                append(origin.syscallName)
                append(" on '")
                append(origin.threadName)
                append('\'')
            }
        }

    internal companion object {
        private const val SOCKET_LINK_PREFIX = "socket:["
        private const val SYNTHETIC_SYSCALL_NUMBER = -1

        private val OPEN_PATH_SYSCALLS: Set<Syscall> =
            setOf(
                Syscall.OPEN,
                Syscall.OPENAT,
                Syscall.OPENAT2,
                Syscall.CREAT,
            )

        private val SOCKET_CREATE_SYSCALLS: Set<Syscall> =
            setOf(
                Syscall.SOCKET,
                Syscall.SOCKETPAIR,
                Syscall.ACCEPT,
                Syscall.ACCEPT4,
            )

        internal fun normalizePathOrSelf(raw: String): String =
            try {
                Path.of(raw).normalize().toString()
            } catch (_: InvalidPathException) {
                raw
            }
    }
}
