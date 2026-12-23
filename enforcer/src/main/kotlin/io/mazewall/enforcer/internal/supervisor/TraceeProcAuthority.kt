package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.internal.TraceeProcMemory
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.fd.retireAfter
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.lifecycle.Pid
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
    private var memory: SupervisorOwnedFd? = null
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
        readable(address, length)
        val source = memory ?: openRelative("mem", NativeConstants.O_CLOEXEC).also { memory = it }
        return when (val result = TraceeProcMemory(engine).read(source.handle, address, length)) {
            is LinuxNative.SyscallResult.Error -> throw TraceeAuthorityFailure(if (result.errno == NativeConstants.EIO) NativeConstants.EFAULT else result.errno)
            is LinuxNative.SyscallResult.Success -> result.value.also { readable(address, it.size) }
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

    /** SUPPRESSION-RATIONALE: Check overflow, permission and range guards before forced reads; concurrent map mutation still is not an atomic snapshot. */
    context(arena: NativeArena)
    private fun readable(
        address: Long,
        length: Int,
    ) {
        requireValidReadRange(address, length)
        val end = address + length
        var covered = address
        val maps = readFile(proc, "maps", MAX_MAPS_BYTES, engine)
        for (line in maps.lineSequence()) {
            val next = advanceReadableCoverage(line, covered, end) ?: continue
            covered = next
            if (covered == end) return
        }
        throw TraceeAuthorityFailure(NativeConstants.EFAULT)
    }

    private fun requireValidReadRange(
        address: Long,
        length: Int,
    ) {
        if (address <= 0 || length <= 0 || address > Long.MAX_VALUE - length) {
            throw TraceeAuthorityFailure(NativeConstants.EFAULT)
        }
    }

    private fun advanceReadableCoverage(
        line: String,
        covered: Long,
        end: Long,
    ): Long? {
        val range = line.substringBefore(' ').split('-')
        val first = range.firstOrNull()?.toLongOrNull(16)
        val last = range.getOrNull(1)?.toLongOrNull(16)
        return when {
            first == null || last == null || first > covered || covered >= last -> null
            !line.substringAfter(' ').trimStart().startsWith('r') -> throw TraceeAuthorityFailure(NativeConstants.EFAULT)
            else -> minOf(end, last)
        }
    }

    // SUPPRESSION-RATIONALE: Malformed or non-executable proc-map records are skipped independently; only a validated readable executable mapping can supply the snapshot.
    context(arena: NativeArena)
    fun readOnlyNul(): Long {
        val maps = readFile(proc, "maps", MAX_MAPS_BYTES, engine)
        for (line in maps.lineSequence()) {
            val candidate = parseExecutableMapRange(line) ?: continue
            val bytes = read(candidate.first, minOf(64L, candidate.second - candidate.first).toInt())
            val nul = bytes.indexOf(0)
            if (nul >= 0) return candidate.first + nul
        }
        return 0
    }

    private fun parseExecutableMapRange(line: String): Pair<Long, Long>? {
        val columns = line.split(' ', limit = 3)
        if (columns.getOrNull(1) != "r-xp") return null
        val bounds = columns[0].split('-')
        val start = bounds[0].toLongOrNull(16)
        val end = bounds.getOrNull(1)?.toLongOrNull(16)
        return if (start != null && end != null && end > start) start to end else null
    }

    context(arena: NativeArena)
    private fun openRelative(
        path: String,
        flags: Int,
    ): SupervisorOwnedFd = own(engine.fileSystem.openat(proc.handle, arena.allocateFrom(path), OpenFlags(flags)), engine)

    override fun retire() {
        val cleanup = SocketCleanup()
        directories.values.forEach { cleanup.attempt(it::retire) }
        cleanup.attempt { memory?.retire() }
        cleanup.attempt(task::retire)
        cleanup.attempt(proc::retire)
        cleanup.rethrow()
    }

    companion object {
        private const val MAX_STATUS_BYTES = 65536
        private const val MAX_MAPS_BYTES = 4 * 1024 * 1024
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
            return io.mazewall.platform.fd.ResourceRetirement.runWithCleanup(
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
            return io.mazewall.platform.fd.ResourceRetirement.runWithRollback(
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
                    val cleanup = SocketCleanup()
                    cleanup.attempt { pidfd?.retire() }
                    cleanup.attempt(proc::retire)
                    cleanup.rethrow()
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
