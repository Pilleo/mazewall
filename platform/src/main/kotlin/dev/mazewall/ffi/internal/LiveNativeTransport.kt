package dev.mazewall.ffi.internal

import java.lang.foreign.MemorySegment
import java.lang.invoke.MethodHandle

/** Module-private transport seam separating native FFM downcalls from host test doubles. */
internal interface LiveNativeTransport {
    fun info(
        out: MemorySegment,
        outBytes: Int,
    ): Int

    fun lifecycle(
        request: MemorySegment,
        requestBytes: Int,
        out: MemorySegment,
        outBytes: Int,
    ): Int

    fun copy(
        request: MemorySegment,
        requestBytes: Int,
        out: MemorySegment,
        outBytes: Int,
    ): Int

    val hasMatchArguments: Boolean

    fun matchArguments(
        request: MemorySegment,
        requestBytes: Int,
        out: MemorySegment,
        outBytes: Int,
    ): Int
}

internal class MethodHandleLiveNativeTransport(
    private val infoHandle: MethodHandle,
    private val lifecycleHandle: MethodHandle,
    private val copyHandle: MethodHandle,
    private val matchArgumentsHandle: MethodHandle?,
) : LiveNativeTransport {
    override fun info(
        out: MemorySegment,
        outBytes: Int,
    ): Int = SyscallInvoker.liveInfoStatus(infoHandle, out, outBytes)

    override fun lifecycle(
        request: MemorySegment,
        requestBytes: Int,
        out: MemorySegment,
        outBytes: Int,
    ): Int = SyscallInvoker.liveBufferStatus(lifecycleHandle, request, requestBytes, out, outBytes)

    override fun copy(
        request: MemorySegment,
        requestBytes: Int,
        out: MemorySegment,
        outBytes: Int,
    ): Int = SyscallInvoker.liveBufferStatus(copyHandle, request, requestBytes, out, outBytes)

    override val hasMatchArguments: Boolean get() = matchArgumentsHandle != null

    override fun matchArguments(
        request: MemorySegment,
        requestBytes: Int,
        out: MemorySegment,
        outBytes: Int,
    ): Int = SyscallInvoker.liveBufferStatus(checkNotNull(matchArgumentsHandle), request, requestBytes, out, outBytes)
}
