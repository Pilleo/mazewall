package dev.mazewall.profiler.internal.engine

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.MazewallException
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import dev.mazewall.profiler.internal.decoder.SockaddrDecoder

/** Remote reads stay in the owned preparation helper; decoding itself is heap-only and pure. */
internal class ConnectAddressResolver(
    private val memory: ProfilerMemoryReader,
) {
    context(arena: NativeArena)
    fun resolve(
        tid: Tid,
        name: String,
        args: List<Long>,
    ): ConnectResolution {
        val isConnectOrBind = name.equals("CONNECT", ignoreCase = true) || name.equals("BIND", ignoreCase = true)
        if (!isConnectOrBind) return ConnectResolution.NotApplicable
        return resolveSockaddr(tid, args.getOrNull(1), args.getOrNull(2), name.uppercase(java.util.Locale.ROOT))
    }

    context(arena: NativeArena)
    fun resolveSockaddr(
        tid: Tid,
        args: LongArray,
        label: String = "socket",
    ): ConnectResolution = resolveSockaddr(tid, args.getOrNull(1), args.getOrNull(2), label)

    context(arena: NativeArena)
    private fun resolveSockaddr(
        tid: Tid,
        address: Long?,
        rawLength: Long?,
        label: String,
    ): ConnectResolution {
        // connect(2)/bind(2)'s addrlen is a C int; the upper register bits are not part of it.
        val length = rawLength?.toInt()
        if (address == null || address == 0L || length == null || length !in MIN_SOCKADDR_BYTES..SockaddrDecoder.MAX_BYTES) {
            return ConnectResolution.Failed(ConnectResolution.Reason.INVALID_ARGUMENTS, "$label has no bounded socket address")
        }
        return inspect(tid, address, length, label)
    }

    context(arena: NativeArena)
    private fun inspect(
        tid: Tid,
        address: Long,
        length: Int,
        label: String,
    ): ConnectResolution {
        val bytes = try {
            memory.readBytes(tid, address, length)
        } catch (cancelled: java.util.concurrent.CancellationException) {
            throw cancelled
        } catch (failure: MazewallException) {
            return ConnectResolution.Failed(ConnectResolution.Reason.MEMORY_READ_FAILED, "$label memory inspection: ${failure.javaClass.name}: ${failure.message.orEmpty().take(1024)}")
        } catch (failure: IllegalStateException) {
            return ConnectResolution.Failed(ConnectResolution.Reason.MEMORY_READ_FAILED, "$label memory inspection: ${failure.javaClass.name}: ${failure.message.orEmpty().take(1024)}")
        }
        return if (bytes == null || bytes.size != length) {
            ConnectResolution.Failed(ConnectResolution.Reason.TRUNCATED, "$label socket address read was absent or partial")
        } else {
            SockaddrDecoder.decode(bytes)
        }
    }

    private companion object {
        private const val MIN_SOCKADDR_BYTES = 2
    }
}
