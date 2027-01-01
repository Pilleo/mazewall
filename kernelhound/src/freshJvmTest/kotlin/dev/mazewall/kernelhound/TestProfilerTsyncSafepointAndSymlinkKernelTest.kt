@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.IsolatedTestRunner
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.ViolationRule
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

@NeedsFreshJvm
class TestProfilerTsyncSafepointAndSymlinkKernelTest : BaseIntegrationTest() {
    @Test
    fun `cold Two-Step TSYNC install completes cleanly under concurrent GC and stack-trace safepoint pressure`() {
        runIsolated("tsyncUnderSafepointPressureBody")
    }

    @Test
    fun `cold Two-Step TSYNC install completes cleanly across repeated SafepointALot forced 1ms safepoint storms`() {
        repeat(3) {
            runIsolated(
                methodName = "tsyncUnderSafepointPressureBody",
                extraJvmArgs =
                    listOf(
                        "-XX:+UnlockDiagnosticVMOptions",
                        "-XX:+SafepointALot",
                        "-XX:GuaranteedSafepointInterval=1",
                    ),
            )
        }
    }

    @Test
    fun `in-directory relative symlink passes while dotdot and absolute outside targets fail FORBID_DISK_WRITE`() {
        runIsolated("relativeSymlinkBoundaryBody")
    }

    private fun runIsolated(
        methodName: String,
        extraJvmArgs: List<String> = emptyList(),
    ) {
        val baseArgs =
            if (System.getProperty("mazewall.testing.allowBpfOnlyDaemonWithoutLandlock") == "true") {
                listOf("-Dmazewall.testing.allowBpfOnlyDaemonWithoutLandlock=true")
            } else {
                emptyList()
            }
        IsolatedProcessTester.runIsolatedTestWithJvmArgs(
            IsolatedTestRunner::class.java.name,
            baseArgs + extraJvmArgs,
            javaClass.name,
            methodName,
        )
    }

    fun tsyncUnderSafepointPressureBody() {
        val stop = AtomicBoolean(false)
        val pressureErr = AtomicReference<Throwable?>(null)
        val pressureThread =
            Thread
                .ofPlatform()
                .daemon(true)
                .name("safepoint-pressure")
                .start {
                    try {
                        var iteration = 0
                        while (!stop.get()) {
                            if (iteration % 5 == 0) {
                                System.gc()
                            }
                            iteration++
                            assertTrue(Thread.getAllStackTraces().isNotEmpty())
                            Thread.sleep(1L)
                        }
                    } catch (t: Throwable) {
                        pressureErr.set(t)
                    }
                }
        try {
            val spec =
                IoBoundarySpec
                    .builder()
                    .scopeName("kernel-tsync-safepoint-pressure")
                    .forbidDiskWritesOnly(true)
                    .allowFileBackedMmap(true)
                    .orphanWindow(Duration.ZERO)
                    .build()
            KernelHound.assertIoBoundary(spec) {
                assertTrue(System.nanoTime() > 0L)
            }
        } finally {
            stop.set(true)
            pressureThread.join(5_000L)
            KernelHound.shutdown()
        }
        assertTrue(!pressureThread.isAlive, "Safepoint pressure thread failed to exit")
        pressureErr.get()?.let { throw it }
    }

    fun relativeSymlinkBoundaryBody() {
        val scratchDir = Files.createTempDirectory("mazewall-symlink-scratch-")
        val outsideDir = Files.createTempDirectory("mazewall-symlink-outside-")
        val outsideFile = Files.writeString(outsideDir.resolve("secret.txt"), "x")
        val targetInside = Files.writeString(scratchDir.resolve("b"), "ok")
        val relLink = scratchDir.resolve("link-rel")
        val dotdotLink = scratchDir.resolve("link-dotdot")
        val absLink = scratchDir.resolve("link-abs")
        val preExistingDangle = scratchDir.resolve("pre-dangle")
        val danglingOutsideTarget = outsideDir.resolve("dangling-target.txt")
        try {
            val prefixes = listOf(scratchDir.toAbsolutePath().normalize().toString(), scratchDir.toRealPath().toString()).distinct()
            val writeOnlySpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("kernel-symlink-write-only")
                    .forbidDiskWritesOnly(true)
                    .allowFileBackedMmap(true)
                    .allowReadWritePathPrefixes(prefixes)
                    .orphanWindow(Duration.ZERO)
                    .build()

            KernelHound.assertIoBoundary(writeOnlySpec) {
                Files.createSymbolicLink(relLink, Path.of("b"))
                assertTrue(Files.isSymbolicLink(relLink))
            }

            val dotdotErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(writeOnlySpec) {
                        Files.createSymbolicLink(dotdotLink, Path.of("../outside"))
                    }
                }
            assertTrue(dotdotErr.violations.any { it.rule == ViolationRule.FORBID_DISK_WRITE }, dotdotErr.message)

            val absErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(writeOnlySpec) {
                        Files.createSymbolicLink(absLink, outsideFile)
                    }
                }
            assertTrue(absErr.violations.any { it.rule == ViolationRule.FORBID_DISK_WRITE }, absErr.message)

            Files.createSymbolicLink(preExistingDangle, danglingOutsideTarget)
            val preDangleErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(writeOnlySpec) {
                        Files.writeString(preExistingDangle, "escape")
                    }
                }
            assertTrue(preDangleErr.violations.any { it.rule == ViolationRule.FORBID_DISK_WRITE }, preDangleErr.message)
        } finally {
            KernelHound.shutdown()
            Files.deleteIfExists(danglingOutsideTarget)
            Files.deleteIfExists(preExistingDangle)
            Files.deleteIfExists(absLink)
            Files.deleteIfExists(dotdotLink)
            Files.deleteIfExists(relLink)
            Files.deleteIfExists(targetInside)
            Files.deleteIfExists(outsideFile)
            Files.deleteIfExists(scratchDir)
            Files.deleteIfExists(outsideDir)
        }
    }
}
