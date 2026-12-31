package dev.mazewall.profiler.internal.engine
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.platform.engine.NativeSyscallException
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.profiler.api.PathResolutionCause

/**
 * Interface for reading memory and resolving paths from a tracee process or thread.
 */
internal interface ProfilerMemoryReader : TraceeMemoryReader {
    /** Adds typed evidence while honoring existing custom string-reader implementations. */
    context(arena: NativeArena)
    fun readPathString(
        tid: Tid,
        remoteAddr: Long,
        maxLen: Int = 4096,
    ): PathStringRead =
        try {
            readStringFromProcess(tid, remoteAddr, maxLen)?.let(PathStringRead::Text) ?: PathStringRead.Missing
        } catch (failure: dev.mazewall.enforcer.api.ContainmentViolationException) {
            val cause = failure.cause
            if (cause is TraceeMemoryReader.TruncatedStringException) {
                PathStringRead.Truncated(cause.preview, cause.bytesRead)
            } else {
                PathStringRead.Denied(PathResolutionCause.from(cause ?: failure))
            }
        }

    context(arena: NativeArena)
    fun readStringFromProcess(
        tid: Tid,
        remoteAddr: Long,
        maxLen: Int = 4096,
    ): String? =
        try {
        readString(tid, remoteAddr, maxLen)
    } catch (cancellation: java.util.concurrent.CancellationException) {
        throw cancellation
    } catch (e: IllegalStateException) {
        throw dev.mazewall.enforcer.api
            .ContainmentViolationException(e.message ?: "Unknown containment violation", e)
    } catch (e: NativeSyscallException) {
        throw dev.mazewall.enforcer.api
            .ContainmentViolationException(e.message ?: "Unknown containment violation", e)
    }

    context(arena: NativeArena)
    override fun readString(
        tid: Tid,
        remoteAddr: Long,
        maxLen: Int,
    ): String? = with(TraceeMemoryReader.real()) { readString(tid, remoteAddr, maxLen) }

    context(arena: NativeArena)
    override fun readBytes(
        tid: Tid,
        remoteAddr: Long,
        len: Int,
    ): ByteArray? = with(TraceeMemoryReader.real()) { readBytes(tid, remoteAddr, len) }

    context(arena: NativeArena)
    override fun resolveLink(
        tid: Tid,
        link: String,
    ): String? = with(TraceeMemoryReader.real()) { resolveLink(tid, link) }

    context(arena: NativeArena)
    fun resolveExecutable(tid: Tid): String? = null
}

/**
 * Real implementation of [ProfilerMemoryReader] using process_vm_readv and readlink.
 */
internal object RealMemoryReader : ProfilerMemoryReader {
    context(arena: NativeArena)
    override fun resolveLinkResult(
        tid: Tid,
        link: String,
    ): TraceeMemoryReader.LinkTarget = with(TraceeMemoryReader.real()) { resolveLinkResult(tid, link) }

    context(arena: NativeArena)
    override fun resolveExecutable(tid: Tid): String? = normalizeExecutableTarget(resolveLinkResult(tid, "exe"))
}

internal fun normalizeExecutableTarget(target: TraceeMemoryReader.LinkTarget): String? =
    when (target) {
        is TraceeMemoryReader.LinkTarget.PathTarget -> PathNormalizerHelper.normalizePath(target.path)
        is TraceeMemoryReader.LinkTarget.PseudoTarget,
        TraceeMemoryReader.LinkTarget.Truncated,
        TraceeMemoryReader.LinkTarget.Unreadable,
        -> null
    }

/**
 * [ProfilerMemoryReader] backed by a captured [TraceeMemoryReader] instance (distinct from
 * [RealMemoryReader], which dynamically resolves [TraceeMemoryReader.real] per call).
 */
internal class EngineBackedMemoryReader(
    private val delegate: TraceeMemoryReader,
) : ProfilerMemoryReader {
    context(arena: NativeArena)
    override fun readString(
        tid: Tid,
        remoteAddr: Long,
        maxLen: Int,
    ): String? = with(delegate) { readString(tid, remoteAddr, maxLen) }

    context(arena: NativeArena)
    override fun readBytes(
        tid: Tid,
        remoteAddr: Long,
        len: Int,
    ): ByteArray? = with(delegate) { readBytes(tid, remoteAddr, len) }

    context(arena: NativeArena)
    override fun resolveLink(
        tid: Tid,
        link: String,
    ): String? = with(delegate) { resolveLink(tid, link) }

    context(arena: NativeArena)
    override fun resolveLinkResult(
        tid: Tid,
        link: String,
    ): TraceeMemoryReader.LinkTarget = with(delegate) { resolveLinkResult(tid, link) }

    context(arena: NativeArena)
    override fun resolveExecutable(tid: Tid): String? = normalizeExecutableTarget(resolveLinkResult(tid, "exe"))
}
