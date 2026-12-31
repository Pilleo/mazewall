package dev.mazewall.profiler.internal.engine

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.MazewallException
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.profiler.internal.decoder.OpenHowFlagDecoder
import java.util.concurrent.CancellationException

// @ref: docs/architecture/profiler-usernotif.md

private const val OPEN_HOW_PTR_ARG_INDEX = 2
private const val OPEN_HOW_SIZE_ARG_INDEX = 3

/**
 * Reads and decodes Linux `openat2(2)` `struct open_how` flags from tracee memory, failing closed.
 */
context(arena: NativeArena)
internal fun readOpenHowFlags(
    memoryReader: ProfilerMemoryReader,
    tid: Tid,
    args: LongArray,
): Long? {
    val howPtr = args.getOrNull(OPEN_HOW_PTR_ARG_INDEX) ?: 0L
    val howSize = args.getOrNull(OPEN_HOW_SIZE_ARG_INDEX) ?: 0L
    val bytes =
        if (howPtr != 0L && howSize in OpenHowFlagDecoder.OPEN_HOW_MIN_SIZE..OpenHowFlagDecoder.PAGE_SIZE) {
            try {
                memoryReader.readBytes(tid, howPtr, howSize.toInt())
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: MazewallException) {
                null
            } catch (_: IllegalStateException) {
                null
            }
        } else {
            null
        }
    return OpenHowFlagDecoder.decodeOpenHowFlags(bytes, howSize)
}
