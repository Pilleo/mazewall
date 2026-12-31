package dev.mazewall.profiler.internal.engine

import dev.mazewall.enforcer.api.ContainmentViolationException
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.platform.MazewallException
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.profiler.api.ExecArgvResolution
import dev.mazewall.profiler.api.ExecArgvResolution.Reason
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Locale
import java.util.concurrent.CancellationException

/**
 * Reads bounded NUL-terminated `argv` string arrays from `execve`/`execveat` tracee memory.
 */
internal class ExecArgvResolver(
    private val memory: ProfilerMemoryReader,
) {
    context(arena: NativeArena)
    fun resolve(
        tid: Tid,
        syscallName: String,
        args: List<Long>,
    ): ExecArgvResolution {
        val registerIndex = argvRegisterIndex(syscallName) ?: return ExecArgvResolution.NotApplicable
        val argvPtr = args.getOrNull(registerIndex)
        return if (argvPtr == null || argvPtr == 0L) {
            failed(Reason.INVALID_POINTER, "TID ${tid.value}: missing or null argv pointer")
        } else {
            readArgvArray(tid, argvPtr)
        }
    }

    context(arena: NativeArena)
    private fun readArgvArray(
        tid: Tid,
        argvPtr: Long,
    ): ExecArgvResolution {
        val collected = ArrayList<String>()
        var totalBytes = 0
        var terminal: ExecArgvResolution? = null
        var index = 0
        while (index < MAX_ARGV_COUNT && terminal == null) {
            when (val step = readNextArgvEntry(tid, argvPtr, index, totalBytes)) {
                ArgvStep.End -> terminal = ExecArgvResolution.Resolved(collected)
                is ArgvStep.Failure -> terminal = step.resolution
                is ArgvStep.Element -> {
                    collected.add(step.text)
                    totalBytes = step.updatedTotalBytes
                    index++
                }
            }
        }
        return terminal ?: failed(Reason.TOO_MANY_ARGS, "TID ${tid.value}: argv exceeded $MAX_ARGV_COUNT entries")
    }

    context(arena: NativeArena)
    private fun readNextArgvEntry(
        tid: Tid,
        argvPtr: Long,
        index: Int,
        totalBytes: Int,
    ): ArgvStep {
        val slotAddr = slotAddress(argvPtr, index)
            ?: return ArgvStep.Failure(failed(Reason.INVALID_POINTER, "TID ${tid.value}: argv pointer overflow at index $index"))
        return when (val ptrRead = readPointerSlot(tid, slotAddr, index)) {
            is PointerRead.Failure -> ArgvStep.Failure(ptrRead.resolution)
            is PointerRead.Address ->
                if (ptrRead.value == 0L) {
                    ArgvStep.End
                } else {
                    when (val argRead = readArgElement(tid, index, ptrRead.value, totalBytes)) {
                        is ArgRead.Value -> ArgvStep.Element(argRead.text, argRead.updatedTotalBytes)
                        is ArgRead.Failure -> ArgvStep.Failure(argRead.resolution)
                    }
                }
        }
    }

    context(arena: NativeArena)
    private fun readPointerSlot(
        tid: Tid,
        slotAddr: Long,
        index: Int,
    ): PointerRead {
        val bytes =
            try {
                memory.readBytes(tid, slotAddr, POINTER_BYTES)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: MazewallException) {
                return PointerRead.Failure(failed(Reason.MEMORY_READ_FAILED, pointerErrorMessage(tid, index, failure)))
            } catch (failure: IllegalStateException) {
                return PointerRead.Failure(failed(Reason.MEMORY_READ_FAILED, pointerErrorMessage(tid, index, failure)))
            }
        return if (bytes == null || bytes.size != POINTER_BYTES) {
            PointerRead.Failure(failed(Reason.MEMORY_READ_FAILED, "TID ${tid.value}: unreadable argv pointer at index $index"))
        } else {
            PointerRead.Address(ByteBuffer.wrap(bytes).order(ByteOrder.nativeOrder()).long)
        }
    }

    context(arena: NativeArena)
    private fun readArgElement(
        tid: Tid,
        index: Int,
        elemPtr: Long,
        totalBytes: Int,
    ): ArgRead =
        when (val read = readElementString(tid, elemPtr)) {
            is PathStringRead.Text -> {
                val updatedTotal = totalBytes + read.value.toByteArray(Charsets.UTF_8).size
                if (updatedTotal > MAX_TOTAL_BYTES) {
                    ArgRead.Failure(failed(Reason.TRUNCATED, "TID ${tid.value}: total argv bytes exceeded $MAX_TOTAL_BYTES at index $index"))
                } else {
                    ArgRead.Value(read.value, updatedTotal)
                }
            }
            is PathStringRead.Truncated ->
                ArgRead.Failure(failed(Reason.TRUNCATED, "TID ${tid.value}: argv[$index] truncated after ${read.bytesRead} bytes"))
            is PathStringRead.Denied ->
                ArgRead.Failure(failed(Reason.MEMORY_READ_FAILED, "TID ${tid.value}: argv[$index] read denied: ${read.cause.type}"))
            PathStringRead.Missing ->
                ArgRead.Failure(failed(Reason.MEMORY_READ_FAILED, "TID ${tid.value}: argv[$index] pointer unreadable"))
        }

    context(arena: NativeArena)
    private fun readElementString(
        tid: Tid,
        elemPtr: Long,
    ): PathStringRead =
        try {
            memory.readPathString(tid, elemPtr, MAX_ARG_BYTES)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (truncated: TraceeMemoryReader.TruncatedStringException) {
            PathStringRead.Truncated(truncated.preview, truncated.bytesRead)
        } catch (failure: ContainmentViolationException) {
            val cause = failure.cause
            if (cause is TraceeMemoryReader.TruncatedStringException) {
                PathStringRead.Truncated(cause.preview, cause.bytesRead)
            } else {
                PathStringRead.Denied(
                    dev.mazewall.profiler.api.PathResolutionCause
                    .from(cause ?: failure),
                )
            }
        } catch (failure: IllegalStateException) {
            PathStringRead.Denied(
                dev.mazewall.profiler.api.PathResolutionCause
                .from(failure),
            )
        } catch (failure: MazewallException) {
            PathStringRead.Denied(
                dev.mazewall.profiler.api.PathResolutionCause
                .from(failure),
            )
        }

    private fun slotAddress(
        argvPtr: Long,
        index: Int,
    ): Long? {
        if (index < 0) return null
        val byteOffset = index.toLong() * POINTER_BYTES
        val candidate = argvPtr + byteOffset
        val signedOverflow = argvPtr > 0L && candidate < 0L
        val unsignedOverflow = java.lang.Long.compareUnsigned(candidate, argvPtr) < 0
        return if (signedOverflow || unsignedOverflow) null else candidate
    }

    private fun pointerErrorMessage(
        tid: Tid,
        index: Int,
        failure: Throwable,
    ): String = "TID ${tid.value}: argv[$index] pointer read failed (${failure.javaClass.name}): ${failure.message.orEmpty()}"

    private fun argvRegisterIndex(syscallName: String): Int? =
        when (syscallName.uppercase(Locale.ROOT)) {
            "EXECVE" -> EXECVE_ARGV_INDEX
            "EXECVEAT" -> EXECVEAT_ARGV_INDEX
            else -> null
        }

    private fun failed(
        reason: Reason,
        detail: String,
    ): ExecArgvResolution.Failed = ExecArgvResolution.Failed(reason, detail)

    private sealed interface ArgvStep {
        data object End : ArgvStep

        data class Element(
            val text: String,
            val updatedTotalBytes: Int,
        ) : ArgvStep

        data class Failure(
            val resolution: ExecArgvResolution.Failed,
        ) : ArgvStep
    }

    private sealed interface PointerRead {
        data class Address(
            val value: Long,
        ) : PointerRead

        data class Failure(
            val resolution: ExecArgvResolution.Failed,
        ) : PointerRead
    }

    private sealed interface ArgRead {
        data class Value(
            val text: String,
            val updatedTotalBytes: Int,
        ) : ArgRead

        data class Failure(
            val resolution: ExecArgvResolution.Failed,
        ) : ArgRead
    }

    internal companion object {
        const val MAX_ARGV_COUNT: Int = 128
        const val MAX_ARG_BYTES: Int = 4096
        const val MAX_TOTAL_BYTES: Int = 32_768
        private const val EXECVE_ARGV_INDEX: Int = 1
        private const val EXECVEAT_ARGV_INDEX: Int = 2
        private const val POINTER_BYTES: Int = Long.SIZE_BYTES
    }
}
