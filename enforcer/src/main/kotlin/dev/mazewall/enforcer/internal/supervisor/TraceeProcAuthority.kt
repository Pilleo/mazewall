package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.internal.TraceeProcMemory
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.lifecycle.Pid
import java.io.ByteArrayOutputStream

internal class TraceeAuthorityFailure(
    val errno: Int,
) : java.io.IOException("Tracee authority errno=$errno")

/** One pinned task identity. Non-leader imports never borrow the leader's descriptor table. */
internal class TraceeTaskIdentity(
    val tid: Int,
    val tgid: Int,
    private val pidfd: SupervisorOwnedFd,
) : Retireable {
    fun import(
        fd: Int,
        engine: NativeEngine,
    ): SupervisorOwnedFd = TraceeProcAuthority.own(engine.process.pidfdGetFd(pidfd.handle, fd, 0), engine)

    override fun retire() = pidfd.retire()
}

/** Child-owned proc and pidfd handles. All proc lookups after acquisition stay relative to the pinned task. */
internal class TraceeProcAuthority private constructor(
    private val engine: NativeEngine,
    private val proc: SupervisorOwnedFd,
    val task: TraceeTaskIdentity,
    val ppid: Int,
) : Retireable {
    private val directories = mutableMapOf<DirectoryKey, SupervisorOwnedFd>()

    private sealed interface DirectoryKey {
        data object Root : DirectoryKey

        data object Cwd : DirectoryKey

        data class Imported(
            val descriptor: TraceeDirFd,
        ) : DirectoryKey
    }

    context(arena: NativeArena)
    fun directory(
        dirfd: TraceeDirFd,
        absolute: Boolean = false,
    ): SupervisorOwnedFd {
        val key = when {
            absolute -> DirectoryKey.Root
            dirfd.value == NativeConstants.AT_FDCWD -> DirectoryKey.Cwd
            dirfd.value >= 0 -> DirectoryKey.Imported(dirfd)
            else -> throw TraceeAuthorityFailure(NativeConstants.EBADF)
        }
        return directories.getOrPut(key) {
            when (key) {
                DirectoryKey.Root -> openRelative("root", NativeConstants.O_PATH or NativeConstants.O_CLOEXEC)
                DirectoryKey.Cwd -> openRelative("cwd", NativeConstants.O_PATH or NativeConstants.O_CLOEXEC)
                is DirectoryKey.Imported -> import(key.descriptor.value)
            }
        }
    }

    fun import(fd: Int): SupervisorOwnedFd = task.import(fd, engine)

    context(arena: NativeArena)
    fun read(
        address: Long,
        length: Int,
    ): ByteArray {
        requireValidReadRange(address, length)
        return when (val result = TraceeProcMemory(engine).read(task.tid, address, length)) {
            is LinuxNative.SyscallResult.Error ->
                throw TraceeAuthorityFailure(if (result.errno == NativeConstants.EIO) NativeConstants.EFAULT else result.errno)
            is LinuxNative.SyscallResult.Success -> {
                if (result.value.isEmpty()) throw TraceeAuthorityFailure(NativeConstants.EFAULT)
                result.value
            }
        }
    }

    context(arena: NativeArena)
    fun readPath(address: Long): String? {
        if (address == 0L) return null
        val output = ByteArrayOutputStream()
        while (output.size() < PATH_LIMIT) {
            val cursor = address + output.size()
            val length = minOf(PATH_LIMIT - output.size(), PAGE_BYTES - (cursor and PAGE_MASK).toInt())
            val bytes = read(cursor, length)
            val end = bytes.indexOf(0)
            output.write(bytes, 0, if (end >= 0) end else bytes.size)
            if (end >= 0) return output.toString(Charsets.UTF_8)
        }
        throw TraceeAuthorityFailure(NativeConstants.ENAMETOOLONG)
    }

    private fun requireValidReadRange(
        address: Long,
        length: Int,
    ) {
        if (address <= 0 || length <= 0 || address > Long.MAX_VALUE - length) {
            throw TraceeAuthorityFailure(NativeConstants.EFAULT)
        }
    }

    context(arena: NativeArena)
    private fun openRelative(
        path: String,
        flags: Int,
    ): SupervisorOwnedFd = own(engine.fileSystem.openat(proc.handle, arena.allocateFrom(path), OpenFlags(flags)), engine)

    override fun retire() {
        val cleanup = ResourceRetirement()
        directories.values.forEach { cleanup.attempt(it::retire) }
        cleanup.attempt(task::retire)
        cleanup.attempt(proc::retire)
        cleanup.finish()
    }

    companion object {
        private const val MAX_STATUS_BYTES = 65536
        private const val PATH_LIMIT = 4096
        private const val PAGE_BYTES = 4096
        private const val PAGE_MASK = PAGE_BYTES - 1L

        private fun requireMatchingTask(condition: Boolean) {
            if (!condition) throw TraceeAuthorityFailure(NativeConstants.ESRCH)
        }

        context(arena: NativeArena)
        fun <T> withCaptured(
            tid: Int,
            engine: NativeEngine,
            block: (TraceeProcAuthority) -> T,
        ): T {
            val authority = capture(tid, engine)
            return dev.mazewall.platform.fd.ResourceRetirement.runWithCleanup(
                action = { block(authority) },
                cleanup = { attempt(authority::retire) },
            )
        }

        context(arena: NativeArena)
        fun capture(
            tid: Int,
            engine: NativeEngine,
        ): TraceeProcAuthority {
            require(tid > 0)
            val proc = own(engine.fileSystem.open(arena.allocateFrom("/proc/$tid"), OpenFlags(NativeConstants.O_PATH or NativeConstants.O_CLOEXEC)), engine)
            var pidfd: SupervisorOwnedFd? = null
            return dev.mazewall.platform.fd.ResourceRetirement.runWithRollback(
                action = {
                    val status = readFile(proc, "status", MAX_STATUS_BYTES, engine)
                    val tgid = field(status, "Tgid:")
                    requireMatchingTask(field(status, "Pid:") == tid)
                    val ppid = field(status, "PPid:")
                    val exactThread = tid != tgid
                    val acquiredPidfd = own(
                        engine.process.pidfdOpen(
                            Pid(if (exactThread) tid else tgid),
                            if (exactThread) NativeConstants.PIDFD_THREAD else 0,
                        ),
                        engine,
                    )
                    pidfd = acquiredPidfd
                    // A surviving pinned /proc/task directory cannot alias a reused task.
                    // Recheck after pidfd acquisition before any memory/import operation.
                    val verified = readFile(proc, "status", MAX_STATUS_BYTES, engine)
                    requireMatchingTask(field(verified, "Tgid:") == tgid && field(verified, "Pid:") == tid)
                    TraceeProcAuthority(engine, proc, TraceeTaskIdentity(tid, tgid, acquiredPidfd), ppid)
                },
                rollback = {
                    val cleanup = ResourceRetirement()
                    cleanup.attempt { pidfd?.retire() }
                    cleanup.attempt(proc::retire)
                    cleanup.finish()
                },
            )
        }

        private fun field(
            status: String,
            key: String,
        ): Int =
            status
                .lineSequence()
                .firstOrNull { it.startsWith(key) }
            ?.substringAfter(':')
                ?.trim()
                ?.toIntOrNull() ?: throw TraceeAuthorityFailure(NativeConstants.ESRCH)

        context(arena: NativeArena)
        private fun readFile(
            proc: SupervisorOwnedFd,
            name: String,
            limit: Int,
            engine: NativeEngine,
        ): String =
            own(engine.fileSystem.openat(proc.handle, arena.allocateFrom(name), OpenFlags(NativeConstants.O_CLOEXEC)), engine).retireAfter { source ->
                val output = ByteArrayOutputStream()
                val buffer = arena.allocate(PAGE_BYTES.toLong())
                while (true) {
                    val count = when (val read = engine.memory.read(source.handle, buffer, PAGE_BYTES.toLong())) {
                        is LinuxNative.SyscallResult.Error -> throw TraceeAuthorityFailure(read.errno)
                        is LinuxNative.SyscallResult.Success -> read.value.toInt()
                    }
                    if (count == 0) break
                    if (count !in 1..PAGE_BYTES || output.size() + count > limit) throw TraceeAuthorityFailure(NativeConstants.EOVERFLOW)
                    val bytes = ByteArray(count)
                    ManagedSegment.copy(buffer, 0, bytes, 0, count)
                    output.write(bytes)
                }
                output.toString(Charsets.UTF_8)
            }

        internal fun own(
            result: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
            engine: NativeEngine,
        ): SupervisorOwnedFd =
            when (val acquired = SupervisorDescriptorResult.from(result, engine)) {
                is SupervisorDescriptorResult.Opened -> acquired.descriptor
                is SupervisorDescriptorResult.Denied -> throw TraceeAuthorityFailure(acquired.errno)
            }
    }
}
