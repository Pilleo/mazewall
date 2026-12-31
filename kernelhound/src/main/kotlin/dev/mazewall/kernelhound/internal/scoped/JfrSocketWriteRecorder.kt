package dev.mazewall.kernelhound.internal.scoped

import dev.mazewall.platform.fd.Retireable
import java.time.Instant
import java.util.concurrent.atomic.AtomicLong

internal data class JfrSocketWriteEvent(
    val startTime: Instant,
    val endTime: Instant,
    val address: String,
    val port: Int,
    val bytesWritten: Long,
    val threadName: String,
    val topFrames: List<String>,
)

internal data class JfrWindowDump(
    val events: List<JfrSocketWriteEvent>,
    val ringWrapped: Boolean,
)

/** Clean seam isolating `jdk.jfr` bytecode from [JfrSocketWriteRecorder]. */
internal interface JfrBackend : Retireable {
    fun enterScope(scopeSeq: Long)

    fun markScopeEnd(scopeSeq: Long)

    fun dumpScope(scopeSeq: Long): JfrWindowDump?

    fun releaseScope()

    override fun retire() {}
}

/**
 * Runtime-optional wrapper around JDK `jdk.jfr` (`requires static jdk.jfr`).
 * Contains zero `jdk.jfr.*` references so trimmed `jlink` images and AOT builds never load JFR types
 * when `jdk.jfr` is absent from the boot module layer.
 */
internal object JfrSocketWriteRecorder {
    val tempFilePrefix: String = "mazewall-sbob-jfr-${ProcessHandle.current().pid()}-"

    private val totalDumps = AtomicLong(0L)

    private val jfrModulePresent: Boolean by lazy {
        ModuleLayer.boot().findModule("jdk.jfr").isPresent
    }

    @Volatile
    private var backend: JfrBackend? = null

    @Volatile
    private var startupFailed: Boolean = false

    fun isAvailable(): Boolean = jfrModulePresent && ensureStarted()

    @Synchronized
    fun ensureStarted(): Boolean {
        if (!jfrModulePresent || startupFailed) return false
        if (backend == null) {
            backend = try {
                createJfrBackend()
            } catch (_: IllegalStateException) {
                startupFailed = true
                null
            } catch (_: UnsupportedOperationException) {
                startupFailed = true
                null
            }
        }
        return backend != null
    }

    fun enterScope(scopeSeq: Long) {
        backend?.enterScope(scopeSeq)
    }

    fun markScopeEnd(scopeSeq: Long) {
        backend?.markScopeEnd(scopeSeq)
    }

    fun dumpCount(): Long = totalDumps.get()

    fun dumpScope(scopeSeq: Long): JfrWindowDump? {
        val active = backend ?: return null
        totalDumps.incrementAndGet()
        return active.dumpScope(scopeSeq)
    }

    fun releaseScope() {
        backend?.releaseScope()
    }
}
