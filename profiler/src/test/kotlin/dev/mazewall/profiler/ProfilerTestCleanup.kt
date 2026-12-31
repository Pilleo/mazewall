package dev.mazewall.profiler.api

import dev.mazewall.profiler.internal.ProfilerDaemonManager

object ProfilerTestCleanup {
    @JvmStatic
    fun shutdownAndStopDaemon() {
        Profiler.stopDaemonForTest()
        ProfilerDaemonManager.getInstance().stop()
    }
}
