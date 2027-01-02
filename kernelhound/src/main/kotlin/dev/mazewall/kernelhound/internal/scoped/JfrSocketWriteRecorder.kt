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

    private sealed interface JfrRecorderState {
        data object Uninitialized : JfrRecorderState

        data class Active(
            val backend: JfrBackend,
        ) : JfrRecorderState

        data object Failed : JfrRecorderState

        data object Retired : JfrRecorderState
    }

    @Volatile
    private var state: JfrRecorderState = JfrRecorderState.Uninitialized

    fun isAvailable(): Boolean = jfrModulePresent && ensureStarted()

    @Synchronized
    fun ensureStarted(): Boolean =
        if (!jfrModulePresent) {
            false
        } else {
            when (state) {
                is JfrRecorderState.Active -> true
                JfrRecorderState.Failed,
                JfrRecorderState.Retired,
                -> false
                JfrRecorderState.Uninitialized -> {
                    val created =
                        try {
                            createJfrBackend()
                        } catch (_: IllegalStateException) {
                            null
                        } catch (_: UnsupportedOperationException) {
                            null
                        }
                    state = if (created != null) JfrRecorderState.Active(created) else JfrRecorderState.Failed
                    created != null
                }
            }
        }

    private fun activeBackendOrNull(): JfrBackend? = (state as? JfrRecorderState.Active)?.backend

    fun enterScope(scopeSeq: Long) {
        activeBackendOrNull()?.enterScope(scopeSeq)
    }

    fun markScopeEnd(scopeSeq: Long) {
        activeBackendOrNull()?.markScopeEnd(scopeSeq)
    }

    fun dumpCount(): Long = totalDumps.get()

    fun dumpScope(scopeSeq: Long): JfrWindowDump? {
        val active = activeBackendOrNull() ?: return null
        totalDumps.incrementAndGet()
        return active.dumpScope(scopeSeq)
    }

    fun releaseScope() {
        activeBackendOrNull()?.releaseScope()
    }

    @Synchronized
    fun retire() {
        val previous = state
        state = JfrRecorderState.Retired
        if (previous is JfrRecorderState.Active) {
            previous.backend.retire()
        }
    }
}
