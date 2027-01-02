@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.ViolationRule
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.nio.file.Files
import java.time.Duration

@NeedsFreshJvm
@EnabledIfLinuxAndSupported
class TestProfilerDescendantProcessKernelTest : BaseIntegrationTest() {
    @Test
    fun `descendant cat reads allowed file cleanly and reports forbidden sibling read with spawning stack`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "descendantReadBody")
    }

    @Test
    fun `descendant write outside allowedReadWritePathPrefixes fails with disk write or disk io violation`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "descendantWriteBody")
    }

    @Test
    fun `background shell surviving scope return fails with ORPHANED_SUBPROCESS`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "orphanedSubprocessBody")
    }

    fun descendantReadBody() {
        val allowedDir = Files.createTempDirectory("mazewall-desc-allow-")
        val secretDir = Files.createTempDirectory("mazewall-desc-secret-")
        val allowedFile = allowedDir.resolve("allowed.txt")
        val secretFile = secretDir.resolve("secret.txt")
        Files.writeString(allowedFile, "hello-descendant")
        Files.writeString(secretFile, "top-secret")
        try {
            val spec =
                IoBoundarySpec
                    .builder()
                    .scopeName("kernel-descendant-read")
                    .diskPolicy(DiskPolicy.Forbidden(allowedReadOnlyPathPrefixes = setOf(allowedDir.toRealPath().toString())))
                    .descendantPolicy(DescendantPolicy.InspectDescendants(ignoreSystemRuntimeReads = true))
                    .orphanWindow(Duration.ZERO)
                    .build()

            val output =
                KernelHound.assertIoBoundaryValue(spec) {
                    val proc = ProcessBuilder("/bin/cat", allowedFile.toRealPath().toString()).start()
                    val text = proc.inputStream.bufferedReader().readText()
                    assertEquals(0, proc.waitFor())
                    text
                }
            assertEquals("hello-descendant", output)

            val err =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(spec) {
                        val proc = ProcessBuilder("/bin/cat", secretFile.toRealPath().toString()).start()
                        proc.inputStream.bufferedReader().readText()
                        proc.waitFor()
                    }
                }
            val diskViolation = err.violations.firstOrNull { it.rule == ViolationRule.FORBID_DISK_IO }
            assertTrue(diskViolation != null, "Expected FORBID_DISK_IO in ${err.message}")
            assertTrue(
                diskViolation!!.stackTrace.any { it.className == "<descendant>" },
                "Expected <descendant> synthetic frame in ${diskViolation.stackTrace}",
            )
            assertTrue(
                diskViolation.stackTrace.any { it.className.contains(javaClass.simpleName) },
                "Expected Java spawning stack frame in ${diskViolation.stackTrace}",
            )
        } finally {
            KernelHound.shutdown()
            Files.deleteIfExists(allowedFile)
            Files.deleteIfExists(secretFile)
            Files.deleteIfExists(allowedDir)
            Files.deleteIfExists(secretDir)
        }
    }

    fun descendantWriteBody() {
        val scratchDir = Files.createTempDirectory("mazewall-desc-rw-")
        val forbiddenDir = Files.createTempDirectory("mazewall-desc-ro-")
        val forbiddenTarget = forbiddenDir.resolve("escaped.txt")
        try {
            val spec =
                IoBoundarySpec
                    .builder()
                    .scopeName("kernel-descendant-write")
                    .diskPolicy(DiskPolicy.ReadOnly(allowedWritePathPrefixes = setOf(scratchDir.toRealPath().toString())))
                    .descendantPolicy(DescendantPolicy.InspectDescendants(ignoreSystemRuntimeReads = true))
                    .orphanWindow(Duration.ZERO)
                    .build()

            val err =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(spec) {
                        val target = forbiddenDir.toRealPath().resolve("escaped.txt")
                        val proc =
                            ProcessBuilder("/bin/sh", "-c", "echo escaped > \"$target\"")
                                .start()
                        proc.waitFor()
                    }
                }
            assertTrue(
                err.violations.any { it.rule == ViolationRule.FORBID_DISK_WRITE || it.rule == ViolationRule.FORBID_DISK_IO },
                "Expected FORBID_DISK_WRITE or FORBID_DISK_IO in ${err.message}",
            )
            assertTrue(
                err.violations
                    .filter { it.rule == ViolationRule.FORBID_DISK_WRITE || it.rule == ViolationRule.FORBID_DISK_IO }
                    .any { v -> v.stackTrace.any { it.className == "<descendant>" } },
                "Expected <descendant> synthetic frame in ${err.message}",
            )
        } finally {
            KernelHound.shutdown()
            Files.deleteIfExists(forbiddenTarget)
            Files.deleteIfExists(scratchDir)
            Files.deleteIfExists(forbiddenDir)
        }
    }

    fun orphanedSubprocessBody() {
        val spawnedHandles = mutableListOf<ProcessHandle>()
        var rootProcess: Process? = null
        var sleeperPid: Long? = null
        try {
            val spec =
                IoBoundarySpec
                    .builder()
                    .scopeName("kernel-orphan-subprocess")
                    .descendantPolicy(DescendantPolicy.InspectDescendants(forbidOrphanedSubprocesses = true))
                    .orphanWindow(Duration.ZERO)
                    .build()

            val err =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(spec) {
                        val proc = ProcessBuilder("/bin/sh", "-c", "sleep 30 >/dev/null 2>&1 & pid=\$!; echo \$pid; sleep 0.2").start()
                        rootProcess = proc
                        sleeperPid =
                            proc.inputStream
                                .bufferedReader()
                                .readLine()
                                ?.trim()
                                ?.toLongOrNull()
                        val capturedSleeper = sleeperPid
                        if (capturedSleeper != null) {
                            ProcessHandle.of(capturedSleeper).ifPresent(spawnedHandles::add)
                        }
                        proc.toHandle().descendants().forEach(spawnedHandles::add)
                    }
                }
            val orphans = err.violations.filter { it.rule == ViolationRule.ORPHANED_SUBPROCESS }
            assertTrue(orphans.isNotEmpty(), "Expected ORPHANED_SUBPROCESS in ${err.message}")
            assertTrue(
                orphans.any { v -> v.stackTrace.any { it.className == "<descendant>" } },
                "Expected <descendant> synthetic frame in ${err.message}",
            )
            val expectedPids = setOfNotNull(sleeperPid, rootProcess?.pid())
            if (expectedPids.isNotEmpty()) {
                assertTrue(
                    orphans.any { v -> v.tid.toLong() in expectedPids || expectedPids.any { pid -> v.detail.contains("pid=$pid") } },
                    "Expected orphan pid in $expectedPids, got ${err.message}",
                )
            }
            orphans.forEach { v ->
                ProcessHandle.of(v.tid.toLong()).ifPresent { handle -> spawnedHandles.add(handle) }
            }
        } finally {
            rootProcess?.toHandle()?.descendants()?.forEach {
                it.destroyForcibly()
                awaitExitBounded(it)
            }
            spawnedHandles.forEach {
                it.destroyForcibly()
                awaitExitBounded(it)
            }
            rootProcess?.let { proc ->
                proc.destroyForcibly()
                proc.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)
            }
            KernelHound.shutdown()
        }
    }

    private fun awaitExitBounded(handle: ProcessHandle) {
        try {
            handle.onExit().get(2_000L, java.util.concurrent.TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        } catch (_: java.util.concurrent.TimeoutException) {
            // Bounded wait elapsed; NativeArenaSuiteLeakListener reports any survivor.
        } catch (_: java.util.concurrent.ExecutionException) {
            // Process handle already exited or failed.
        } catch (_: java.util.concurrent.CancellationException) {
            // Exit future cancelled.
        }
    }
}
