@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.GrantedDescriptorIdentity
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.platform.syscall.Syscall
import java.nio.file.InvalidPathException
import java.nio.file.Path

// @ref: docs/architecture/proposal-testing-profiler.md

internal data class PathEscapeMemoKey(
    val path: String,
    val isSecondaryPath: Boolean,
    val readWriteOnly: Boolean,
    val followLeaf: Boolean = false,
)

internal object IoBoundaryDiskFilter {
    fun effectiveSecondaryDiskPath(
        syscall: Syscall,
        primaryPath: String?,
        secondaryPath: String?,
    ): String? =
        when {
            secondaryPath == null -> null
            syscall != Syscall.SYMLINK && syscall != Syscall.SYMLINKAT -> secondaryPath
            secondaryPath.isEmpty() || secondaryPath.startsWith('/') || ".." in secondaryPath.split('/') -> secondaryPath
            primaryPath == null || !primaryPath.startsWith('/') || ".." in primaryPath.split('/') -> secondaryPath
            else ->
                try {
                    Path
                        .of(primaryPath)
                        .parent
                        ?.resolve(secondaryPath)
                        ?.normalize()
                        ?.toString()
                        ?: secondaryPath
                } catch (_: InvalidPathException) {
                    secondaryPath
                }
        }

    fun findForbiddenPath(
        obs: IoSyscallObservation,
        writeLike: Boolean,
        spec: IoBoundarySpec,
        allowedReadOnlyPrefixes: List<String>,
        allowedReadWritePrefixes: List<String> = emptyList(),
        escapeMemo: MutableMap<PathEscapeMemoKey, Boolean>? = null,
        combinedReadPrefixes: List<String>? = null,
    ): String? {
        val effectiveSecondary = effectiveSecondaryDiskPath(obs.syscall, obs.pathOperand, obs.secondaryPathOperand)
        val primaryViolation =
            checkForbiddenPathOperand(
                obs = obs,
                path = obs.pathOperand,
                isSecondaryPath = false,
                writeLike = writeLike,
                spec = spec,
                allowedReadOnlyPrefixes = allowedReadOnlyPrefixes,
                allowedReadWritePrefixes = allowedReadWritePrefixes,
                displayPath = obs.pathOperand ?: "<unreadable-path>",
                escapeMemo = escapeMemo,
                combinedReadPrefixes = combinedReadPrefixes,
            )
        if (primaryViolation != null) return primaryViolation
        if (obs.syscall in ZeroCopySyscallInspector.DUAL_PATH_DISK_SYSCALLS && obs.secondaryPathOperand == null) {
            return "<unreadable-path>"
        }
        return effectiveSecondary?.let { secondary ->
            checkForbiddenPathOperand(
                obs = obs,
                path = secondary,
                isSecondaryPath = true,
                writeLike = writeLike,
                spec = spec,
                allowedReadOnlyPrefixes = allowedReadOnlyPrefixes,
                allowedReadWritePrefixes = allowedReadWritePrefixes,
                displayPath = obs.secondaryPathOperand ?: secondary,
                escapeMemo = escapeMemo,
                combinedReadPrefixes = combinedReadPrefixes,
            )
        }
    }

    internal fun checkReadWriteEscapeOrNull(
        obs: IoSyscallObservation,
        path: String?,
        isSecondaryPath: Boolean,
        allowedReadWritePrefixes: List<String>,
        displayPath: String = path ?: "<unreadable-path>",
        escapeMemo: MutableMap<PathEscapeMemoKey, Boolean>? = null,
    ): String? {
        if (path == null || !isAllowedReadWritePath(path, allowedReadWritePrefixes)) {
            return displayPath
        }
        val escaped =
            checkEscapeMemoized(
                obs = obs,
                path = path,
                isSecondaryPath = isSecondaryPath,
                allowedPrefixes = allowedReadWritePrefixes,
                readWriteOnly = true,
                escapeMemo = escapeMemo,
            )
        return if (escaped) "$displayPath (symlink escapes allowedReadWritePathPrefixes)" else null
    }

    internal fun checkReadAllowedEscapeOrNull(
        obs: IoSyscallObservation,
        path: String,
        isSecondaryPath: Boolean,
        combinedReadPrefixes: List<String>,
        displayPath: String = path,
        escapeMemo: MutableMap<PathEscapeMemoKey, Boolean>? = null,
    ): String? {
        val escaped =
            checkEscapeMemoized(
                obs = obs,
                path = path,
                isSecondaryPath = isSecondaryPath,
                allowedPrefixes = combinedReadPrefixes,
                readWriteOnly = false,
                escapeMemo = escapeMemo,
            )
        return if (escaped) "$displayPath (symlink escapes allowed read path prefixes)" else null
    }

    private fun checkEscapeMemoized(
        obs: IoSyscallObservation,
        path: String,
        isSecondaryPath: Boolean,
        allowedPrefixes: List<String>,
        readWriteOnly: Boolean,
        escapeMemo: MutableMap<PathEscapeMemoKey, Boolean>?,
    ): Boolean {
        val followLeaf =
            AllowedWritePathGuard.followsLeafSymlink(obs, isSecondaryPath) ||
                AllowedWritePathGuard.forcesDirectoryFollow(path)
        val key = if (escapeMemo != null) PathEscapeMemoKey(path, isSecondaryPath, readWriteOnly, followLeaf) else null
        if (key != null) {
            val cached = escapeMemo?.get(key)
            if (cached != null) return cached
        }
        val escaped =
            AllowedWritePathGuard.escapesAllowedPrefixes(
                rawPath = path,
                allowedPrefixes = allowedPrefixes,
                followLeaf = followLeaf,
            )
        if (key != null && escapeMemo != null) {
            escapeMemo[key] = escaped
        }
        return escaped
    }

    private fun checkForbiddenPathOperand(
        obs: IoSyscallObservation,
        path: String?,
        isSecondaryPath: Boolean,
        writeLike: Boolean,
        spec: IoBoundarySpec,
        allowedReadOnlyPrefixes: List<String>,
        allowedReadWritePrefixes: List<String>,
        displayPath: String,
        escapeMemo: MutableMap<PathEscapeMemoKey, Boolean>?,
        combinedReadPrefixes: List<String>?,
    ): String? {
        val forbiddenKind = isForbiddenDiskKind(FdDescriptorTable.classifyFilePath(path), writeLike, spec)
        val matchesReadPrefix =
            path != null &&
                (isAllowedReadOnlyPath(path, isWriteLike = false, allowedReadOnlyPrefixes) || isAllowedReadWritePath(path, allowedReadWritePrefixes))
        return when {
            !forbiddenKind -> null
            writeLike -> checkReadWriteEscapeOrNull(obs, path, isSecondaryPath, allowedReadWritePrefixes, displayPath, escapeMemo)
            spec.ignoreJdkRuntimeMetadataReads &&
                JdkRuntimeMetadataPaths.isExemptRead(
                    path,
                    followLeaf = AllowedWritePathGuard.followsLeafSymlink(obs, isSecondaryPath) || path?.endsWith('/') == true,
                ) -> null
            !matchesReadPrefix -> displayPath
            else ->
                checkReadAllowedEscapeOrNull(
                    obs,
                    path,
                    isSecondaryPath,
                    combinedReadPrefixes ?: (allowedReadOnlyPrefixes + allowedReadWritePrefixes),
                    displayPath,
                    escapeMemo,
                )
        }
    }

    fun findOffendingRole(
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
        spec: IoBoundarySpec,
        allowedReadOnlyPrefixes: List<String>,
        allowedReadWritePrefixes: List<String> = emptyList(),
        allowedGrantedDescriptors: Set<GrantedDescriptorIdentity> = emptySet(),
    ): ResolvedFdRole? =
        roles.firstOrNull { role ->
            if (role.isUnreadableRemoteFd) {
                true
            } else {
                val path = role.meta.path ?: if (roles.size == 1) obs.pathOperand else null
                val exemptJdkMetadata = !role.isWriteRole && spec.ignoreJdkRuntimeMetadataReads && JdkRuntimeMetadataPaths.isExemptRead(path)
                isForbiddenDiskKind(ZeroCopySyscallInspector.classifyDiskFdKind(obs.syscall, role.meta), role.isWriteRole, spec) &&
                    !exemptJdkMetadata &&
                    !isAllowedReadWritePath(path, allowedReadWritePrefixes) &&
                    !isAllowedReadOnlyPath(path, role.isWriteRole, allowedReadOnlyPrefixes) &&
                    !isAllowedGrantedRead(role.meta, role.isWriteRole, allowedGrantedDescriptors)
            }
        }

    fun isAllowedReadWritePath(
        path: String?,
        allowedReadWritePrefixes: List<String>,
    ): Boolean =
        path != null &&
            allowedReadWritePrefixes.isNotEmpty() &&
            FdDescriptorTable.isUnderDirectoryRoot(path, allowedReadWritePrefixes)

    fun isAllowedReadWriteMmap(
        path: String?,
        allowedReadWritePrefixes: List<String>,
    ): Boolean = isAllowedReadWritePath(path, allowedReadWritePrefixes)

    fun isAllowedReadOnlyMmap(
        path: String?,
        flags: Int,
        prot: Int,
        allowedReadOnlyPrefixes: List<String>,
    ): Boolean =
        !BlindSpotRules.isSharedWriteMmap(flags, prot) &&
            isAllowedReadOnlyPath(path, isWriteLike = false, allowedReadOnlyPrefixes = allowedReadOnlyPrefixes)

    fun isAllowedGrantedRead(
        meta: ObservedFdMetadata?,
        isWriteLike: Boolean,
        allowedGrantedDescriptors: Set<GrantedDescriptorIdentity>,
    ): Boolean {
        if (isWriteLike || meta == null || allowedGrantedDescriptors.isEmpty()) return false
        val identity = GrantedDescriptorIdentity(device = meta.device, inode = meta.inode)
        return GrantedDescriptorSupport.isNonZeroIdentity(identity) && identity in allowedGrantedDescriptors
    }

    fun isAllowedGrantedMmap(
        fdMeta: ObservedFdMetadata?,
        prot: Int,
        allowedGrantedDescriptors: Set<GrantedDescriptorIdentity>,
    ): Boolean =
        (prot and NativeConstants.PROT_WRITE) == 0 &&
            isAllowedGrantedRead(fdMeta, isWriteLike = false, allowedGrantedDescriptors = allowedGrantedDescriptors)

    fun isAllowedMmap(
        obs: IoSyscallObservation,
        path: String?,
        allowedReadOnlyPrefixes: List<String>,
        allowedReadWritePrefixes: List<String>,
        allowedGrantedDescriptors: Set<GrantedDescriptorIdentity>,
        allowIoUring: Boolean = false,
    ): Boolean {
        val flags = obs.eventMeta.mmapFlags
        val prot = obs.eventMeta.mmapProt
        return when (BlindSpotRules.classifyMmap(path, flags, prot, allowIoUring)) {
            MmapDisposition.Exempt -> true
            is MmapDisposition.ForbiddenExecutable -> false
            is MmapDisposition.ForbiddenSharedWrite ->
                isAllowedReadWriteMmap(path, allowedReadWritePrefixes)
            is MmapDisposition.RequireAllowedPath ->
                isAllowedReadWriteMmap(path, allowedReadWritePrefixes) ||
                    isAllowedReadOnlyMmap(path, flags, prot, allowedReadOnlyPrefixes) ||
                    isAllowedGrantedMmap(obs.fdMeta, prot, allowedGrantedDescriptors)
        }
    }

    fun isAllowedGrantedEmptyPathStat(
        obs: IoSyscallObservation,
        writeLike: Boolean,
        allowedGrantedDescriptors: Set<GrantedDescriptorIdentity>,
    ): Boolean =
        (obs.syscall == Syscall.FSTATAT || obs.syscall == Syscall.STATX) &&
            obs.eventMeta.effectMeta.hasAtEmptyPathFlag &&
            obs.pathOperand == "" &&
            isAllowedGrantedRead(obs.fdMeta, writeLike, allowedGrantedDescriptors)

    fun findDiskIoViolation(
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
        writeLike: Boolean,
        spec: IoBoundarySpec,
        allowedReadOnlyPrefixes: List<String>,
        allowedReadWritePrefixes: List<String>,
        escapeMemo: MutableMap<PathEscapeMemoKey, Boolean>? = null,
        combinedReadPrefixes: List<String>? = null,
    ): Pair<String, ObservedFdMetadata?>? =
        if (obs.syscall in ZeroCopySyscallInspector.PATH_DISK_SYSCALLS) {
            val isEmptyPathStat =
                (obs.syscall == Syscall.FSTATAT || obs.syscall == Syscall.STATX) &&
                    obs.eventMeta.effectMeta.hasAtEmptyPathFlag &&
                    obs.pathOperand == ""
            val exempt =
                isAllowedGrantedEmptyPathStat(obs, writeLike, spec.allowedGrantedDescriptors) ||
                    isAllowedProcSelfFdReopen(obs, writeLike, spec.allowedGrantedDescriptors)
            when {
                exempt -> null
                isEmptyPathStat -> evaluateEmptyPathStat(obs, writeLike, spec, allowedReadOnlyPrefixes, allowedReadWritePrefixes)
                else ->
                    findForbiddenPath(
                        obs = obs,
                        writeLike = writeLike,
                        spec = spec,
                        allowedReadOnlyPrefixes = allowedReadOnlyPrefixes,
                        allowedReadWritePrefixes = allowedReadWritePrefixes,
                        escapeMemo = escapeMemo,
                        combinedReadPrefixes = combinedReadPrefixes,
                    )?.let { "Disk I/O on $it" to obs.fdMeta }
            }
        } else if (obs.syscall in ZeroCopySyscallInspector.FD_DISK_SYSCALLS) {
            findOffendingRole(obs, roles, spec, allowedReadOnlyPrefixes, allowedReadWritePrefixes, spec.allowedGrantedDescriptors)
                ?.let { role -> "Disk I/O on ${role.meta.path ?: obs.pathOperand ?: "<unreadable-path>"}" to role.meta }
        } else {
            null
        }

    private fun evaluateEmptyPathStat(
        obs: IoSyscallObservation,
        writeLike: Boolean,
        spec: IoBoundarySpec,
        allowedReadOnlyPrefixes: List<String>,
        allowedReadWritePrefixes: List<String>,
    ): Pair<String, ObservedFdMetadata?>? {
        val meta = obs.fdMeta
        if (obs.eventMeta.effectMeta.hasUnreadableRemoteFd || meta == null) {
            return "Disk I/O on ${meta?.path ?: "<unreadable-path>"}" to meta
        }
        val exemptJdkMetadata = !writeLike && spec.ignoreJdkRuntimeMetadataReads && JdkRuntimeMetadataPaths.isExemptRead(meta.path)
        val allowed =
            !isForbiddenDiskKind(meta.kind, writeLike, spec) ||
                exemptJdkMetadata ||
                isAllowedReadWritePath(meta.path, allowedReadWritePrefixes) ||
                isAllowedReadOnlyPath(meta.path, writeLike, allowedReadOnlyPrefixes) ||
                isAllowedGrantedRead(meta, writeLike, spec.allowedGrantedDescriptors)
        return if (allowed) null else "Disk I/O on ${meta.path ?: "<unreadable-path>"}" to meta
    }

    fun isAllowedProcSelfFdReopen(
        obs: IoSyscallObservation,
        writeLike: Boolean,
        allowedGrantedDescriptors: Set<GrantedDescriptorIdentity>,
    ): Boolean {
        val isOpen = obs.syscall == Syscall.OPEN || obs.syscall == Syscall.OPENAT || obs.syscall == Syscall.OPENAT2
        val openFlags = obs.eventMeta.openFlags
        val identity = obs.eventMeta.effectMeta.procSelfFdReopenIdentity
        return isOpen &&
            !writeLike &&
            !obs.eventMeta.openFlagsUnreadable &&
            GrantedDescriptorSupport.parseProcSelfFdTarget(obs.pathOperand) != null &&
            openFlags != null &&
            !PayloadMemoryReader.isWriteOpenFlags(openFlags, failClosed = true) &&
            identity != null &&
            allowedGrantedDescriptors.isNotEmpty() &&
            GrantedDescriptorSupport.isNonZeroIdentity(identity) &&
            identity in allowedGrantedDescriptors
    }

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
    val socketDomain: Int = -1,
    val socketType: Int = -1,
    val socketpairDomain: Int = -1,
    val socketpairType: Int = -1,
    val execFdLeaks: List<IoBoundaryEffectRules.ExecFdLeak> = emptyList(),
    val openFlags: Long? = null,
    val openFlagsUnreadable: Boolean = false,
    val procSelfFdReopenIdentity: GrantedDescriptorIdentity? = null,
    val hasAtEmptyPathFlag: Boolean = false,
    val hasUnreadableRemoteFd: Boolean = false,
    val hasAtSymlinkNoFollowFlag: Boolean = false,
    val hasAtSymlinkFollowFlag: Boolean = false,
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
    val descendantProcess: DescendantProcessRecord? = null,
) {
    val sockDomain: Int get() = effectMeta.sockDomain
    val sockType: Int get() = effectMeta.sockType
    val sockaddrFamily: Int get() = effectMeta.sockaddrFamily
    val socketDomain: Int get() = effectMeta.socketDomain
    val socketType: Int get() = effectMeta.socketType
    val socketpairDomain: Int get() = effectMeta.socketpairDomain
    val socketpairType: Int get() = effectMeta.socketpairType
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
