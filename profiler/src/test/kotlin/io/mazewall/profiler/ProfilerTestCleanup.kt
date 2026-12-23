package io.mazewall.profiler.api

import io.mazewall.profiler.internal.ProfilerDaemonManager

object ProfilerTestCleanup {
    @JvmStatic
    fun shutdownAndStopDaemon() {
        Profiler.stopDaemonForTest()
        ProfilerDaemonManager.getInstance().stop()
    }
}
