@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.hotspot

import io.mazewall.platform.lifecycle.Pid
import io.mazewall.profiler.api.HotSpotObservationTarget
import io.mazewall.profiler.api.HotSpotOptions
import io.mazewall.profiler.api.HotSpotProfilingException
import io.mazewall.profiler.api.HotSpotProfilingSession as PublicSession

internal fun interface HotSpotSessionFactory {
    fun attach(
        pid: Pid,
        options: HotSpotOptions,
    ): PublicSession
}

internal object RealHotSpotSessionFactory : HotSpotSessionFactory {
    fun observe(
        target: HotSpotObservationTarget,
        options: HotSpotOptions,
    ): PublicSession = admit("HotSpot observation admission refused") { HotSpotBackend().observe(target, options.internalOptions) }

    override fun attach(
        pid: Pid,
        options: HotSpotOptions,
    ): PublicSession = admit("HotSpot admission refused") { HotSpotBackend().attach(pid, options.internalOptions) }

    private fun admit(
        message: String,
        open: () -> HotSpotProfilingSession,
    ): PublicSession =
        try {
            PublicSession(open())
        } catch (failure: HotSpotSessionFailure) {
            throw HotSpotProfilingException.from(failure)
        } catch (failure: java.io.IOException) {
            refuse(message, failure)
        } catch (failure: IllegalArgumentException) {
            refuse(message, failure)
        } catch (failure: IllegalStateException) {
            refuse(message, failure)
        } catch (failure: SecurityException) {
            refuse(message, failure)
        }

    private fun refuse(
        message: String,
        cause: Throwable,
    ): Nothing = throw HotSpotProfilingException(message, cause, null, null, emptyList(), "", 0)
}
