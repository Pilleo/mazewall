package dev.mazewall.enforcer

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
import dev.mazewall.ffi.networking.SupervisorSocketUtils
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.testing.awaitCondition
import org.junit.jupiter.api.Test
import java.io.File
import kotlin.test.assertTrue

@NeedsFreshJvm
class SupervisorDoSIntegrationTest {
    @Test
    fun testBoundedThreadCreation() {
        if (!System.getProperty("os.name").equals("Linux", ignoreCase = true)) return

        val context = SupervisorDaemonManager.getInstance().getOrSpawnSharedDaemon()
        val pid = context.daemonProcess.pid()
        val socketPath = context.socketPath

        val baselineThreads = getThreadCount(pid)
        val baselineDescriptors = getDescriptorCount(pid)
        System.err.println("Baseline threads for supervisor ($pid): $baselineThreads")

        val connections = mutableListOf<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>>()
        val numConnections = 250 // More than MAX_CONNECTIONS (200)
        try {
            repeat(numConnections) {
                val fd = SupervisorSocketUtils.connectDescriptorWithRetry(socketPath)
                connections.add(fd)
            }

            if (baselineDescriptors >= 0) {
                awaitCondition(description = "supervisor accepted its 200-connection capacity") {
                    getDescriptorCount(pid) >= baselineDescriptors + 200
                }
            } else {
                // Hardened SupervisorDaemon sets PR_SET_DUMPABLE=0, restricting /proc/<pid>/fd from same-UID readers.
                awaitCondition(description = "supervisor spawned connection threads under PR_SET_DUMPABLE=0") {
                    getThreadCount(pid) > baselineThreads
                }
            }

            val currentThreads = getThreadCount(pid)
            System.err.println("Threads after $numConnections connections: $currentThreads")

            // MAX_CONNECTIONS is 200. Baseline is around 20. Total should be around 220.
            // We'll allow a margin.
            val maxExpected = 200 + baselineThreads + 10
            assertTrue(
                currentThreads <= maxExpected,
                "Thread count should be bounded. Expected at most $maxExpected, got $currentThreads",
            )
        } finally {
            connections.forEach {
                LinuxNative.fileSystem.close(it)
            }
            SupervisorDaemonManager.getInstance().stop()
        }
    }

    private fun getThreadCount(pid: Long): Int {
        val statusFile = File("/proc/$pid/status")
        if (!statusFile.exists()) return -1
        val line = statusFile.readLines().find { it.startsWith("Threads:") } ?: return -1
        return line.substringAfter("Threads:").trim().toInt()
    }

    private fun getDescriptorCount(pid: Long): Int = File("/proc/$pid/fd").list()?.size ?: -1
}
