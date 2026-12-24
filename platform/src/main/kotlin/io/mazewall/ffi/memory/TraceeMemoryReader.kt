package io.mazewall.ffi.memory

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeFileSystem
import io.mazewall.platform.engine.NativeMemory
import io.mazewall.platform.engine.map
import io.mazewall.platform.engine.onFailure
import io.mazewall.platform.engine.onSuccess
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.lifecycle.Pid
import io.mazewall.platform.lifecycle.Tid
import java.lang.foreign.Arena
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.nio.charset.StandardCharsets
import java.util.Locale

private const val PATH_MAX_VAL = 4096L
private const val DELETED_LINK_SUFFIX = " (deleted)"
private const val HEX_PREVIEW_BYTES = 64
private const val ADDRESS_RADIX = 16
private const val PROCESS_VM_READ_TIMEOUT_MS = 100L
private const val PROCESS_VM_READ_MAX_ATTEMPTS = 8

/**
 * Shared utility for reading memory and resolving paths from remote processes/threads using process_vm_readv and readlink.
 */
@MazewallInternal
public interface TraceeMemoryReader {
    /** Typed result of resolving a `/proc/<tid>/...` symlink target. */
    public sealed interface LinkTarget {
        public data class PathTarget(
            public val path: String,
            public val deleted: Boolean,
        ) : LinkTarget

        public data class PseudoTarget(
            public val raw: String,
        ) : LinkTarget

        public data object Truncated : LinkTarget

        public data object Unreadable : LinkTarget
    }

    /** Typed diagnostic; the original IllegalStateException entry-point contract is preserved. */
    public class TruncatedStringException(
        public val bytesRead: Int,
        public val preview: String,
        message: String,
    ) : IllegalStateException(message)

    /** The kernel kept interrupting a bounded tracee-memory read until its retry budget expired. */
    public class ReadRetryExhaustedException(
        public val attempts: Int,
        public val errno: Int,
        deadlineExpired: Boolean,
    ) : IllegalStateException(
        "Tracee memory read did not complete after $attempts attempt(s): errno=$errno (EINTR), deadlineExpired=$deadlineExpired",
    )

    /** A caller interruption stopped the read before another native attempt could begin. */
    public class ReadInterruptedException(
        public val attempts: Int,
    ) : IllegalStateException("Tracee memory read interrupted after $attempts attempt(s)")

    context(arena: NativeArena)
    public fun readString(
        tid: Tid,
        remoteAddr: Long,
        maxLen: Int = 4096,
    ): String?

    context(arena: NativeArena)
    public fun readBytes(
        tid: Tid,
        remoteAddr: Long,
        len: Int,
    ): ByteArray?

    context(arena: NativeArena)
    public fun resolveLink(
        tid: Tid,
        link: String,
    ): String?

    context(arena: NativeArena)
    public fun resolveLinkResult(
        tid: Tid,
        link: String,
    ): LinkTarget {
        val raw = resolveLink(tid, link) ?: return LinkTarget.Unreadable
        return if (raw.startsWith("/")) {
            LinkTarget.PathTarget(raw, deleted = false)
        } else {
            LinkTarget.PseudoTarget(raw)
        }
    }

    private class InjectedReal(
        private val memory: NativeMemory,
        private val fileSystem: NativeFileSystem,
    ) : TraceeMemoryReader {
        context(arena: NativeArena)
        override fun readString(
            tid: Tid,
            remoteAddr: Long,
            maxLen: Int,
        ): String? {
            if (remoteAddr == 0L) return null
            val bytes = readBytes(tid, remoteAddr, maxLen) ?: return null
            var len = 0
            var hasNullTerminator = false
            while (len < bytes.size) {
                if (bytes[len] == 0.toByte()) {
                    hasNullTerminator = true
                    break
                }
                len++
            }
            if (!hasNullTerminator) {
                val preview = bytes.take(HEX_PREVIEW_BYTES).joinToString("") { String.format(Locale.ROOT, "%02X", it) }
                throw TruncatedStringException(
                    len,
                    preview,
                    "Remote string from TID ${tid.value} at address 0x${remoteAddr.toString(ADDRESS_RADIX)} lacks null terminator within $maxLen bytes. Read: $len bytes. Hex preview: $preview",
                )
            }
            return String(bytes, 0, len, StandardCharsets.UTF_8)
        }

        context(arena: NativeArena)
        override fun readBytes(
            tid: Tid,
            remoteAddr: Long,
            len: Int,
        ): ByteArray? {
            if (remoteAddr == 0L) return null
            val localBuf = arena.allocate(len.toLong())
            localBuf.fill(0)
            val localIov = IovecSegment(arena.allocate(Layouts.IOVEC).unwrap)
            localIov.setIovBase(localBuf.unwrap)
            localIov.setIovLen(len.toLong())
            val remoteIov = IovecSegment(arena.allocate(Layouts.IOVEC).unwrap)
            remoteIov.setIovBase(MemorySegment.ofAddress(remoteAddr))
            remoteIov.setIovLen(len.toLong())

            val retryBudget = ProcessVmReadRetryBudget.default()
            val res = readProcessVm(
                memory,
                tid,
                localIov,
                remoteIov,
                retryBudget,
            )
            return if (res is LinuxNative.SyscallResult.Success && res.value > 0) {
                val bytesRead = res.value.toInt()
                val dest = ByteArray(bytesRead)
                MemorySegment.copy(localBuf.unwrap, ValueLayout.JAVA_BYTE, 0L, dest, 0, bytesRead)
                dest
            } else {
                permissionFailure(res, tid, remoteAddr)
            }
        }

        private fun readProcessVm(
            memory: NativeMemory,
            tid: Tid,
            localIov: IovecSegment,
            remoteIov: IovecSegment,
            retryBudget: ProcessVmReadRetryBudget,
        ): LinuxNative.SyscallResult<Long, *> {
            var attempts = 0
            while (true) {
                if (Thread.currentThread().isInterrupted) throw ReadInterruptedException(attempts)
                attempts++
                val result = memory.processVmReadv(
                    Pid(tid.value),
                    ConfinedSegment(localIov.segment),
                    1,
                    ConfinedSegment(remoteIov.segment),
                    1,
                    0,
                )
                if (result !is LinuxNative.SyscallResult.Error<*> || result.errno != NativeConstants.EINTR) return result
                val deadlineExpired = retryBudget.deadline.isExpired()
                if (attempts >= retryBudget.maxAttempts || deadlineExpired) {
                    throw ReadRetryExhaustedException(attempts, result.errno, deadlineExpired)
                }
                Thread.yield()
            }
        }

        private fun permissionFailure(
            result: LinuxNative.SyscallResult<Long, *>,
            tid: Tid,
            remoteAddr: Long,
        ): ByteArray? {
            if (result is LinuxNative.SyscallResult.Error<*> &&
                (result.errno == NativeConstants.EPERM || result.errno == NativeConstants.EACCES)
            ) {
                error(
                    "Permission denied reading memory from TID ${tid.value} at address 0x${remoteAddr.toString(ADDRESS_RADIX)} (errno=${result.errno})",
                )
            }
            return null
        }

        private data class ProcessVmReadRetryBudget(
            val deadline: Deadline,
            val maxAttempts: Int,
        ) {
            companion object {
                fun default(): ProcessVmReadRetryBudget =
                    ProcessVmReadRetryBudget(
                        deadline = Deadline.afterMillis(PROCESS_VM_READ_TIMEOUT_MS),
                        maxAttempts = PROCESS_VM_READ_MAX_ATTEMPTS,
                    )
            }
        }

        context(arena: NativeArena)
        override fun resolveLink(
            tid: Tid,
            link: String,
        ): String? {
            val procPath = "/proc/${tid.value}/$link"
            val pathSeg = arena.allocateFrom(procPath)
            val buf = arena.allocate(PATH_MAX_VAL)
            val res = fileSystem.readlink(ConfinedSegment(pathSeg.unwrap), ConfinedSegment(buf.unwrap), PATH_MAX_VAL)
            return res.onSuccess { }.map { buf.unwrap.copyToString(it.toInt()).removeSuffix(DELETED_LINK_SUFFIX) }.getOrNull()
        }

        context(arena: NativeArena)
        override fun resolveLinkResult(
            tid: Tid,
            link: String,
        ): LinkTarget {
            val procPath = "/proc/${tid.value}/$link"
            val pathSeg = arena.allocateFrom(procPath)
            val probeSize = PATH_MAX_VAL + 1L
            val buf = arena.allocate(probeSize)
            val res = fileSystem.readlink(ConfinedSegment(pathSeg.unwrap), ConfinedSegment(buf.unwrap), probeSize)
            return when (res) {
                is LinuxNative.SyscallResult.Error -> LinkTarget.Unreadable
                is LinuxNative.SyscallResult.Success -> {
                    val bytesRead = res.value
                    if (bytesRead < 0L || bytesRead > PATH_MAX_VAL) {
                        LinkTarget.Truncated
                    } else {
                        val raw = buf.unwrap.copyToString(bytesRead.toInt())
                        if (!raw.startsWith("/")) {
                            LinkTarget.PseudoTarget(raw)
                        } else {
                            val deleted = raw.endsWith(DELETED_LINK_SUFFIX)
                            val cleanPath = if (deleted) raw.removeSuffix(DELETED_LINK_SUFFIX) else raw
                            LinkTarget.PathTarget(cleanPath, deleted)
                        }
                    }
                }
            }
        }

        private fun MemorySegment.copyToString(len: Int): String {
            val bytes = this.asSlice(0L, len.toLong()).toArray(ValueLayout.JAVA_BYTE)
            return String(bytes, StandardCharsets.UTF_8)
        }
    }

    public companion object {
        public fun captured(engine: NativeEngine): TraceeMemoryReader = InjectedReal(engine.memory, engine.fileSystem)

        /** Construct a reader backed by the process' Linux native adapters. */
        @JvmStatic
        public fun real(): TraceeMemoryReader = captured(LinuxNative.snapshot())
    }

    /** Compatibility singleton retained for existing callers. */
    public object Real : TraceeMemoryReader {
        context(arena: NativeArena)
        override fun readString(
            tid: Tid,
            remoteAddr: Long,
            maxLen: Int,
        ): String? = real().readString(tid, remoteAddr, maxLen)

        context(arena: NativeArena)
        override fun readBytes(
            tid: Tid,
            remoteAddr: Long,
            len: Int,
        ): ByteArray? = real().readBytes(tid, remoteAddr, len)

        context(arena: NativeArena)
        override fun resolveLink(
            tid: Tid,
            link: String,
        ): String? = real().resolveLink(tid, link)

        context(arena: NativeArena)
        override fun resolveLinkResult(
            tid: Tid,
            link: String,
        ): LinkTarget = real().resolveLinkResult(tid, link)
    }
}
