@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.testing.internal.testing

import io.mazewall.platform.syscall.Syscall
import io.mazewall.testing.api.FdKind
import io.mazewall.testing.api.IoBoundarySpec
import io.mazewall.testing.api.ObservedFdMetadata

// @ref: docs/architecture/proposal-testing-profiler.md

internal object IoBoundaryDiskFilter {
    fun findForbiddenPath(
        obs: IoSyscallObservation,
        writeLike: Boolean,
        spec: IoBoundarySpec,
        allowedReadOnlyPrefixes: List<String>,
    ): String? =
        when {
            isForbiddenDiskPath(obs.pathOperand, writeLike, spec, allowedReadOnlyPrefixes) ->
                obs.pathOperand ?: "<unreadable-path>"
            obs.secondaryPathOperand != null && isForbiddenDiskPath(obs.secondaryPathOperand, writeLike, spec, allowedReadOnlyPrefixes) ->
                obs.secondaryPathOperand
            else -> null
        }

    fun findOffendingRole(
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
        spec: IoBoundarySpec,
        allowedReadOnlyPrefixes: List<String>,
    ): ResolvedFdRole? =
        roles.firstOrNull { role ->
            val path = role.meta.path ?: if (roles.size == 1) obs.pathOperand else null
            isForbiddenDiskKind(ZeroCopySyscallInspector.classifyDiskFdKind(obs.syscall, role.meta), role.isWriteRole, spec) &&
                !isAllowedReadOnlyPath(path, role.isWriteRole, allowedReadOnlyPrefixes)
        }

    fun isAllowedReadOnlyMmap(
        path: String?,
        flags: Int,
        prot: Int,
        allowedReadOnlyPrefixes: List<String>,
    ): Boolean =
        !BlindSpotRules.isSharedWriteMmap(flags, prot) &&
            isAllowedReadOnlyPath(path, isWriteLike = false, allowedReadOnlyPrefixes = allowedReadOnlyPrefixes)

    private fun isForbiddenDiskPath(
        path: String?,
        isWriteLike: Boolean,
        spec: IoBoundarySpec,
        allowedReadOnlyPrefixes: List<String>,
    ): Boolean =
        isForbiddenDiskKind(FdDescriptorTable.classifyFilePath(path), isWriteLike, spec) &&
            !isAllowedReadOnlyPath(path, isWriteLike, allowedReadOnlyPrefixes)

    private fun isAllowedReadOnlyPath(
        path: String?,
        isWriteLike: Boolean,
        allowedReadOnlyPrefixes: List<String>,
    ): Boolean =
        !isWriteLike &&
            path != null &&
            allowedReadOnlyPrefixes.isNotEmpty() &&
            FdDescriptorTable.isUnderDirectoryRoot(path, allowedReadOnlyPrefixes)

    private fun isForbiddenDiskKind(
        kind: FdKind?,
        isWriteLike: Boolean,
        spec: IoBoundarySpec,
    ): Boolean =
        when (kind) {
            FdKind.REGULAR_FILE_APP, FdKind.REGULAR_FILE_TEMP -> true
            FdKind.REGULAR_FILE_CLASSPATH -> !spec.ignoreClasspathJars || isWriteLike
            FdKind.DB_SOCKET,
            FdKind.DNS_SOCKET,
            FdKind.EXTERNAL_NETWORK_SOCKET,
            FdKind.REGULAR_FILE_ETC_RESOLVER,
            FdKind.EVENT_LOOP_SELECTOR,
            FdKind.OTHER,
            null,
            -> false
        }
}

internal data class IoEffectMeta(
    val sockDomain: Int = -1,
    val sockType: Int = -1,
    val sockaddrFamily: Int = -1,
    val socketpairDomain: Int = -1,
    val execFdLeaks: List<IoBoundaryEffectRules.ExecFdLeak> = emptyList(),
    val openFlags: Long? = null,
    val openFlagsUnreadable: Boolean = false,
)

internal class IoEventMeta(
    val tid: Int = 0,
    val notifId: Long = 0L,
    val hasPathWriteIntent: Boolean = false,
    val stackProvider: (() -> List<StackTraceElement>)? = null,
    val mmapFlags: Int = 0,
    val mmapProt: Int = 0,
    val secondaryPathOperand: String? = null,
    val zeroCopyFds: ZeroCopyFdMetadata? = null,
    val effectMeta: IoEffectMeta = IoEffectMeta(),
) {
    val sockDomain: Int get() = effectMeta.sockDomain
    val sockType: Int get() = effectMeta.sockType
    val sockaddrFamily: Int get() = effectMeta.sockaddrFamily
    val socketpairDomain: Int get() = effectMeta.socketpairDomain
    val execFdLeaks: List<IoBoundaryEffectRules.ExecFdLeak> get() = effectMeta.execFdLeaks
    val openFlags: Long? get() = effectMeta.openFlags
    val openFlagsUnreadable: Boolean get() = effectMeta.openFlagsUnreadable
}

internal class IoSyscallObservation(
    val syscall: Syscall,
    val syscallNumber: Int,
    val fdMeta: ObservedFdMetadata?,
    val pathOperand: String?,
    val correlation: TaskCorrelation,
    val offsetMillis: Double,
    val afterScopeClose: Boolean,
    val concurrentInFlight: Int = 1,
    val isScopeAffiliated: Boolean = true,
    val eventMeta: IoEventMeta = IoEventMeta(),
) {
    val secondaryPathOperand: String? get() = eventMeta.secondaryPathOperand
    val zeroCopyFds: ZeroCopyFdMetadata? get() = eventMeta.zeroCopyFds
}
