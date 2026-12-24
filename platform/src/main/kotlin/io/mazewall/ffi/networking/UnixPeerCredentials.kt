package io.mazewall.ffi.networking

import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.memory.writeInt
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.platform.syscall.Syscall
import java.lang.foreign.MemoryLayout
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
            val credential = arena.allocate(CREDENTIAL_LAYOUT)
            val length = arena
                .allocate(ValueLayout.JAVA_INT)
                .also { it.writeInt(0, CREDENTIAL_BYTES) }
            engine.raw
                .syscall(
                    Arch.current()[Syscall.GETSOCKOPT].toLong(),
                    NativeArg.FdArg(socket),
                    NativeArg.IntArg(SOL_SOCKET),
                    NativeArg.IntArg(SO_PEERCRED),
                    NativeArg.MemoryArg(credential),
                    NativeArg.MemoryArg(length),
                ).getOrThrow("authenticate Unix peer")
            require(length.readInt(0) == CREDENTIAL_BYTES) { "Unix peer credential size mismatch" }
            UnixPeerIdentity(
                pid = credential.readInt(0).toLong(),
                uid = credential.readInt(UID_OFFSET).toUInt().toLong(),
                gid = credential.readInt(GID_OFFSET).toUInt().toLong(),
            ).also { require(it.pid > 0) { "invalid Unix peer PID" } }
        }

    public fun verifyPeer(
        engine: NativeEngine,
        socket: FileDescriptor<*, FdState.Open, FdOwnership>,
        expectedPid: Long,
        expectedUid: Long = engine.raw.syscall(Arch.current()[Syscall.GETEUID].toLong()).getOrThrow("geteuid"),
    ) {
        val peer = observe(engine, socket)
        if (peer.pid != expectedPid || peer.uid != expectedUid) {
            throw SecurityException(
                "Unauthorized Unix peer credentials: expected pid=$expectedPid uid=$expectedUid, got pid=${peer.pid} uid=${peer.uid}",
            )
        }
    }

    private const val CREDENTIAL_BYTES = 3 * Int.SIZE_BYTES
    private const val UID_OFFSET = 4L
    private const val GID_OFFSET = 8L
    private val CREDENTIAL_LAYOUT =
        MemoryLayout.structLayout(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_INT,
        )
    private const val SOL_SOCKET = 1
    private const val SO_PEERCRED = 17
}
