package dev.mazewall.ffi.networking

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import java.lang.foreign.ValueLayout

/** Kernel-authenticated identity of the process connected to a Linux Unix socket. */
@MazewallInternal
public data class UnixPeerIdentity(
    val pid: Long,
    val uid: Long,
    val gid: Long,
)

@MazewallInternal
public object UnixPeerCredentials {
    public fun observe(
        engine: NativeEngine,
        socket: FileDescriptor<*, FdState.Open, FdOwnership>,
    ): UnixPeerIdentity =
        NativeArena.ofConfined().use { arena ->
            val credential = arena.allocate(Layouts.UCRED)
            val length = arena
                .allocate(ValueLayout.JAVA_INT)
                .also { it.writeInt(0, Layouts.UCRED_SIZE.toInt()) }
            engine.raw
                .syscall(
                    Arch.current()[Syscall.GETSOCKOPT].toLong(),
                    NativeArg.FdArg(socket),
                    NativeArg.IntArg(SOL_SOCKET),
                    NativeArg.IntArg(SO_PEERCRED),
                    NativeArg.MemoryArg(credential),
                    NativeArg.MemoryArg(length),
                ).getOrThrow("authenticate Unix peer")
            require(length.readInt(0) == Layouts.UCRED_SIZE.toInt()) { "Unix peer credential size mismatch" }
            UnixPeerIdentity(
                pid = credential.readInt(Layouts.UCRED_PID_OFFSET).toLong(),
                uid = credential.readInt(Layouts.UCRED_UID_OFFSET).toUInt().toLong(),
                gid = credential.readInt(Layouts.UCRED_GID_OFFSET).toUInt().toLong(),
            ).also { require(it.pid > 0) { "invalid Unix peer PID" } }
        }

    public fun verifyPeer(
        engine: NativeEngine,
        socket: FileDescriptor<*, FdState.Open, FdOwnership>,
        expectedPid: Long,
        expectedUid: Long = engine.raw.syscall(Arch.current()[Syscall.GETEUID].toLong()).getOrThrow("geteuid"),
        expectedGid: Int? = null,
    ) {
        val peer = observe(engine, socket)
        val gidMismatch = expectedGid != null && peer.gid != expectedGid.toUInt().toLong()
        if (peer.pid != expectedPid || peer.uid != expectedUid || gidMismatch) {
            val expectedGidSuffix = expectedGid?.let { " gid=${it.toUInt()}" }.orEmpty()
            throw SecurityException(
                "Unauthorized Unix peer credentials: expected pid=$expectedPid uid=$expectedUid$expectedGidSuffix, " +
                    "got pid=${peer.pid} uid=${peer.uid} gid=${peer.gid}",
            )
        }
    }

    private const val SOL_SOCKET = 1
    private const val SO_PEERCRED = 17
}
