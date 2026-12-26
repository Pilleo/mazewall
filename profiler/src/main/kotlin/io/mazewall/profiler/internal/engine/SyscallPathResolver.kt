package io.mazewall.profiler.internal.engine
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.platform.MazewallException
import io.mazewall.platform.lifecycle.Pid
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.profiler.api.PathResolution
import io.mazewall.profiler.api.PathResolutionCause
import io.mazewall.profiler.api.PathResolutionFailure
import io.mazewall.profiler.api.SyscallEvent
import io.mazewall.profiler.api.SyscallEventState
import io.mazewall.profiler.api.combinePathResolution
import io.mazewall.profiler.api.pathOperands
import io.mazewall.profiler.api.resolved

private const val STATX_FLAGS_ARG_INDEX = 2
private const val FSTATAT_FLAGS_ARG_INDEX = 3
private const val EXECVEAT_FLAGS_ARG_INDEX = 4

/**
 * Resolves syscall path arguments by reading from the tracee's memory.
 * Transforms `SyscallEvent.Raw` into `SyscallEvent.Resolved`.
 */
internal class SyscallPathResolver(
    private val memoryReader: ProfilerMemoryReader,
    private val ledger: SessionEventLedger? = null,
) {
    context(arena: NativeArena)
    fun resolve(event: SyscallEvent<SyscallEventState.Raw>): SyscallEvent<SyscallEventState.Resolved> {
        val execArgv = ExecArgvResolver(memoryReader).resolve(event.tid, event.syscallName, event.args)
        val openerExecutable =
            if (isOpenAttributionSyscall(event.syscallName)) {
                memoryReader.resolveExecutable(event.tid)
            } else {
                null
            }
        val rawArgs = event.args.toLongArray()
        val openHowFlags =
            if (event.syscallName.equals("OPENAT2", ignoreCase = true)) {
                OpenHowFlagDecoder.readOpenHowFlags(memoryReader, event.tid, rawArgs)
            } else {
                null
            }
        return SyscallEvent.fromEvidence(
            event.tid,
            event.syscallName,
            event.args,
            resolveEvidence(event.tid, event.syscallName, rawArgs),
            ConnectAddressResolver(memoryReader).resolve(event.tid, event.syscallName, event.args),
            event.stackTrace,
            execArgv,
            openerExecutable,
            openHowFlags,
        )
    }

    private fun isOpenAttributionSyscall(syscallName: String): Boolean =
        when (syscallName.uppercase(java.util.Locale.ROOT)) {
            "OPEN", "OPENAT", "OPENAT2", "CREAT" -> true
            else -> false
        }

    context(arena: NativeArena)
    fun resolveEvidence(
        tid: Tid,
        syscallName: String,
        args: LongArray,
    ): PathResolution {
        val upper = syscallName.uppercase(java.util.Locale.ROOT)
        if (isDescriptorSyscall(upper, args)) {
            return resolveDescriptor(tid, args.getOrNull(0))
        }
        val operands = pathOperands(syscallName)
        val results = operands.mapIndexed { index, operand ->
            val dirfd = operand.dirFdRegister?.let { args.getOrNull(it) } ?: NativeConstants.AT_FDCWD.toLong()
            readOperand(tid, index, args.getOrNull(operand.register), dirfd, operand.dirFdRegister != null && args.getOrNull(operand.dirFdRegister) == null)
        }
        return combinePathResolution(results.flatMap { it.paths }, results.flatMap { it.failures })
    }

    private fun isDescriptorSyscall(
        upperName: String,
        args: LongArray,
    ): Boolean =
        when (upperName) {
            "FSTAT", "FCHMOD", "FCHOWN", "FTRUNCATE" -> true
            "UTIMENSAT" -> args.getOrNull(1) == 0L
            "STATX" -> (args.getOrNull(STATX_FLAGS_ARG_INDEX) ?: 0L) and NativeConstants.AT_EMPTY_PATH.toLong() != 0L && args.getOrNull(1) == 0L
            "NEWFSTATAT", "FSTATAT64" -> (args.getOrNull(FSTATAT_FLAGS_ARG_INDEX) ?: 0L) and NativeConstants.AT_EMPTY_PATH.toLong() != 0L && args.getOrNull(1) == 0L
            "EXECVEAT" -> (args.getOrNull(EXECVEAT_FLAGS_ARG_INDEX) ?: 0L) and NativeConstants.AT_EMPTY_PATH.toLong() != 0L && args.getOrNull(1) == 0L
            else -> false
        }

    context(arena: NativeArena)
    private fun resolveDescriptor(
        tid: Tid,
        fd: Long?,
    ): PathResolution =
        when {
        fd == null -> failed(0, PathResolutionFailure.Reason.Missing, "TID ${tid.value}: missing descriptor")
        fd.toInt() < 0 -> failed(0, PathResolutionFailure.Reason.DirFdUnresolved, "TID ${tid.value}: invalid fd=$fd")
        else -> resolveRelativePath(tid, 0, "", fd)
    }

    /** Legacy list entry points project the evidence; production events keep the full result. */
    context(arena: NativeArena)
    fun resolvePaths(
        tid: Tid,
        syscallName: String,
        args: LongArray,
    ): List<String> = resolveEvidence(tid, syscallName, args).paths

    context(arena: NativeArena)
    fun resolvePaths(
        tid: Tid,
        syscallName: String,
        args: List<Long>,
    ): List<String> = resolvePaths(tid, syscallName, args.toLongArray())

    context(arena: NativeArena)
    private fun readOperand(
        tid: Tid,
        index: Int,
        address: Long?,
        dirfd: Long,
        missingDirfd: Boolean,
    ): PathResolution {
        val context = "TID ${tid.value} address=${address?.let { "0x${it.toString(16)}" } ?: "null"} dirfd=$dirfd"
        if (address == null || address == 0L) {
            return failed(index, PathResolutionFailure.Reason.Missing, "$context: missing path pointer")
        }
        val read = memoryReader.readPathString(tid, address)
        ledger?.record(SessionEvent.VmReadvResolved(System.nanoTime(), tid.value.toLong(), read is PathStringRead.Text))
        return when (read) {
            PathStringRead.Missing -> failed(index, PathResolutionFailure.Reason.Missing, "$context: no readable path")
            is PathStringRead.Denied -> failed(index, PathResolutionFailure.Reason.VmReadDenied, "$context: memory read denied", read.cause)
            is PathStringRead.Truncated -> failed(index, PathResolutionFailure.Reason.Truncated, "$context: no terminator in ${read.bytesRead} bytes; preview=${read.preview}")
            is PathStringRead.Text -> {
                if (read.value.startsWith("/")) {
                    PathResolution.Resolved(listOf(PathNormalizerHelper.normalizePath(read.value)))
                } else if (missingDirfd) {
                    failed(index, PathResolutionFailure.Reason.DirFdUnresolved, "$context: missing dirfd for '${read.value}'")
                } else {
                    resolveRelativePath(tid, index, read.value, dirfd)
                }
            }
        }
    }

    context(arena: NativeArena)
    private fun resolveRelativePath(
        tid: Tid,
        index: Int,
        path: String,
        dirfd: Long,
    ): PathResolution {
        val context = "TID ${tid.value} relative path '$path' (dirfd=$dirfd)"
        return try {
            val target = resolveDirfdTarget(tid, dirfd)
            mapDirfdTarget(target, path, index, context)
        } catch (failure: io.mazewall.enforcer.api.ContainmentViolationException) {
            failed(index, PathResolutionFailure.Reason.DirFdUnresolved, context, PathResolutionCause.from(failure))
        } catch (failure: MazewallException) {
            failed(index, PathResolutionFailure.Reason.DirFdUnresolved, context, PathResolutionCause.from(failure))
        } catch (cancellation: java.util.concurrent.CancellationException) {
            throw cancellation
        } catch (failure: IllegalStateException) {
            failed(index, PathResolutionFailure.Reason.DirFdUnresolved, context, PathResolutionCause.from(failure))
        }
    }

    context(arena: NativeArena)
    private fun resolveDirfdTarget(
        tid: Tid,
        dirfd: Long,
    ): TraceeMemoryReader.LinkTarget =
        when {
            dirfd.toInt() == NativeConstants.AT_FDCWD -> memoryReader.resolveLinkResult(tid, "cwd")
            dirfd.toInt() >= 0 -> memoryReader.resolveLinkResult(tid, "fd/${dirfd.toInt()}")
            else -> TraceeMemoryReader.LinkTarget.Unreadable
        }

    private fun mapDirfdTarget(
        target: TraceeMemoryReader.LinkTarget,
        path: String,
        index: Int,
        context: String,
    ): PathResolution =
        when (target) {
            is TraceeMemoryReader.LinkTarget.PathTarget ->
                if (target.deleted) {
                    failed(index, PathResolutionFailure.Reason.DirFdUnresolved, "$context: unlinked target '${target.path}'")
                } else {
                    val combined = if (path.isEmpty()) target.path else "${target.path}/$path"
                    PathResolution.Resolved(listOf(PathNormalizerHelper.normalizePath(combined)))
                }
            TraceeMemoryReader.LinkTarget.Truncated ->
                failed(index, PathResolutionFailure.Reason.Truncated, context)
            is TraceeMemoryReader.LinkTarget.PseudoTarget ->
                if (path.isEmpty()) PathResolution.NotApplicable else failed(index, PathResolutionFailure.Reason.DirFdUnresolved, context)
            TraceeMemoryReader.LinkTarget.Unreadable ->
                failed(index, PathResolutionFailure.Reason.DirFdUnresolved, context)
        }

    private fun failed(
        index: Int,
        reason: PathResolutionFailure.Reason,
        detail: String,
        cause: PathResolutionCause? = null,
    ): PathResolution.Failed = PathResolution.Failed(listOf(PathResolutionFailure(index, reason, detail, cause)))
}

internal object PathNormalizerHelper {
    private const val MAX_FAST_PATH_CHARS = 4096
    private const val MAX_FAST_PATH_SEGMENTS = 128

    private val threadLocalScratch = ThreadLocal.withInitial { PathScratch() }

    private class PathScratch(
        private val chars: CharArray = CharArray(MAX_FAST_PATH_CHARS),
        private val stack: IntArray = IntArray(MAX_FAST_PATH_SEGMENTS),
    ) {
        var stackSize = 0
            private set
        var outLen = 0
            private set

        fun reset(isAbsolute: Boolean) {
            stackSize = 0
            outLen = if (isAbsolute) {
                chars[0] = '/'
                1
            } else {
                0
            }
        }

        fun tryAppendSegment(
            path: String,
            start: Int,
            end: Int,
        ): Boolean {
            val compLen = end - start
            val needsSep = outLen > 0 && chars[outLen - 1] != '/'
            val nextOutLen = outLen + compLen + if (needsSep) 1 else 0
            if (stackSize >= stack.size || nextOutLen > chars.size) return false
            if (needsSep) chars[outLen++] = '/'
            stack[stackSize++] = outLen
            for (k in start until end) {
                chars[outLen + k - start] = path[k]
            }
            outLen += compLen
            return true
        }

        fun applyParent(
            path: String,
            start: Int,
            end: Int,
            isAbsolute: Boolean,
        ): Boolean {
            if (canPopSegment()) {
                popSegment(isAbsolute)
                return true
            }
            return if (isAbsolute) true else tryAppendSegment(path, start, end)
        }

        fun finish(isAbsolute: Boolean): String {
            if (outLen == 0) {
                return if (isAbsolute) "/" else "."
            }
            return String(chars, 0, outLen)
        }

        private fun canPopSegment(): Boolean {
            if (stackSize == 0) return false
            val lastStart = stack[stackSize - 1]
            val lastLen = outLen - lastStart
            return !(lastLen == 2 && chars[lastStart] == '.' && chars[lastStart + 1] == '.')
        }

        private fun popSegment(isAbsolute: Boolean) {
            stackSize--
            val poppedStart = stack[stackSize]
            outLen = if (poppedStart > 0 && chars[poppedStart - 1] == '/') poppedStart - 1 else poppedStart
            if (isAbsolute && outLen == 0) outLen = 1
        }
    }

    fun normalizePath(path: String): String {
        if (path.isEmpty()) return path
        val isAbsolute = path.startsWith('/')
        val scratch = threadLocalScratch.get()
        scratch.reset(isAbsolute)
        var index = 0
        val len = path.length
        while (index < len) {
            val start = skipSlashes(path, index, len)
            if (start >= len) break
            index = findSegmentEnd(path, start, len)
            if (!applySegment(scratch, path, start, index, isAbsolute)) {
                return java.nio.file.Paths
                    .get(path)
                    .normalize()
                    .toString()
            }
        }
        return scratch.finish(isAbsolute)
    }

    private fun skipSlashes(
        path: String,
        from: Int,
        len: Int,
    ): Int {
        var i = from
        while (i < len && path[i] == '/') i++
        return i
    }

    private fun findSegmentEnd(
        path: String,
        from: Int,
        len: Int,
    ): Int {
        var i = from
        while (i < len && path[i] != '/') i++
        return i
    }

    private fun applySegment(
        scratch: PathScratch,
        path: String,
        start: Int,
        end: Int,
        isAbsolute: Boolean,
    ): Boolean {
        val compLen = end - start
        if (compLen == 1 && path[start] == '.') return true
        if (compLen == 2 && path[start] == '.' && path[start + 1] == '.') {
            return scratch.applyParent(path, start, end, isAbsolute)
        }
        return scratch.tryAppendSegment(path, start, end)
    }

    fun pathStartsWith(
        path: String,
        prefix: String,
    ): Boolean {
        if (path == prefix) return true
        if (prefix == "/") return path.startsWith("/")
        return path.startsWith(prefix) && path.length > prefix.length && path[prefix.length] == '/'
    }
}
