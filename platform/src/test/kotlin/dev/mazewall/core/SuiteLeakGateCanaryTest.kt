package dev.mazewall.core

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.fd.FdEpoch
import dev.mazewall.platform.lifecycle.MazewallInternal
import org.junit.jupiter.api.Test
import org.junit.platform.launcher.core.LauncherConfig
import org.junit.platform.launcher.core.LauncherFactory
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Canary meta-test proving that [NativeArenaSuiteLeakListener] actually fails JUnit Platform
 * session teardown on intentional [NativeArena] and owned [FdEpoch] leaks.
 */
@OptIn(MazewallInternal::class)
class SuiteLeakGateCanaryTest {
    @Test
    fun `launcherSessionClosed fails on leaked NativeArena with allocation stack trace`() {
        val prev = System.getProperty("mazewall.leakAudit")
        System.setProperty("mazewall.leakAudit", "true")
        val listener = NativeArenaSuiteLeakListener()
        val config =
            LauncherConfig
                .builder()
                .enableLauncherSessionListenerAutoRegistration(false)
                .addLauncherSessionListeners(listener)
                .build()
        val leaked = NativeArena.ofConfined()
        try {
            val session = LauncherFactory.openSession(config)
            val failure = assertFailsWith<AssertionError> { session.close() }
            assertTrue(
                failure.message.orEmpty().contains("NativeArena"),
                "Expected NativeArena leak report, got: ${failure.message}",
            )
            assertTrue(
                failure.message.orEmpty().contains("SuiteLeakGateCanaryTest"),
                "Expected allocation stack trace in leak report, got: ${failure.message}",
            )
        } finally {
            leaked.close()
            if (prev == null) System.clearProperty("mazewall.leakAudit") else System.setProperty("mazewall.leakAudit", prev)
        }
    }

    @Test
    fun `assertNoResourceLeaks fails on leaked owned FileDescriptor`() {
        val prev = System.getProperty("mazewall.leakAudit")
        System.setProperty("mazewall.leakAudit", "true")
        val fd = 999_991
        var gen = 0L
        try {
            val failure =
                assertFailsWith<AssertionError> {
                    ResourceLeakAssertions.assertNoResourceLeaks {
                        gen = FdEpoch.adoptKernelReuse(fd)
                    }
                }
            assertTrue(
                failure.message.orEmpty().contains("OwnedFileDescriptor(fd=$fd"),
                "Expected OwnedFileDescriptor leak report, got: ${failure.message}",
            )
        } finally {
            if (gen != 0L) FdEpoch.retire(fd, gen)
            if (prev == null) System.clearProperty("mazewall.leakAudit") else System.setProperty("mazewall.leakAudit", prev)
        }
    }
}
