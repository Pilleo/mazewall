package dev.mazewall.portal.worker

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.portal.Capability
import dev.mazewall.portal.wire.PortalMethod
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.Adler32

/**
 * Worker-side builtins. The broker must never call this; it only exists so the
 * hand-written worker loop can dispatch before KotlinPoet exists.
 */

internal object PortalBuiltinDispatch {
    fun handle(
        method: PortalMethod,
        payload: ByteArray,
        fds: List<Capability.ReadFd>,
        engine: NativeEngine = LinuxNative.snapshot(),
    ): ByteArray =
        when (method) {
            PortalMethod.Echo -> payload
            PortalMethod.Checksum -> fds.single().borrow { checksum(it, engine) }
            PortalMethod.Sleep -> {
                val ms =
                    if (payload.size >= 4) {
                        ((payload[0].toInt() and 0xff) shl 24) or
                            ((payload[1].toInt() and 0xff) shl 16) or
                            ((payload[2].toInt() and 0xff) shl 8) or
                            (payload[3].toInt() and 0xff)
                    } else {
                        60_000
                    }
                Thread.sleep(ms.toLong().coerceAtLeast(0))
                ByteArray(0)
            }
            is PortalMethod.Generated -> throw UnknownPortalMethod(method)
        }

    private fun checksum(
        fd: FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership>,
        engine: NativeEngine,
    ): ByteArray {
        val adler = Adler32()
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(4096)
            val chunk = ByteArray(4096)
            while (true) {
                when (val res = engine.memory.read(fd, buf, 4096)) {
                    is LinuxNative.SyscallResult.Error<*> -> {
                        if (res.errno == NativeConstants.EINTR) continue
                        error("checksum read errno=${res.errno}")
                    }
                    is LinuxNative.SyscallResult.Success -> {
                        if (res.value <= 0L) break
                        val readBytes = res.value.toInt()
                        ManagedSegment.copy(buf, 0L, chunk, 0, readBytes)
                        adler.update(chunk, 0, readBytes)
                    }
                }
            }
        }
        val out = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN)
        out.putInt(adler.value.toInt())
        return out.array()
    }
}

internal class UnknownPortalMethod(
    val method: PortalMethod.Generated,
) : IllegalArgumentException("unknown portal method ${method.wire}")
