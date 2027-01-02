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
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermission
import java.time.Duration
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

@NeedsFreshJvm
class TestProfilerTsyncSafepointAndSymlinkKernelTest : BaseIntegrationTest() {
    @Test
    fun `cold Two-Step TSYNC install completes cleanly under concurrent GC and stack-trace safepoint pressure`() {
        runIsolated("tsyncUnderSafepointPressureBody")
    }

    @ParameterizedTest(name = "SafepointALot storm #{0}")
    @ValueSource(ints = [1, 2, 3])
    fun `cold Two-Step TSYNC install completes cleanly across SafepointALot forced 1ms safepoint storms`(iteration: Int) {
        assertTrue(iteration in 1..3)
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

    @Test
    fun `in-directory relative symlink passes while dotdot and absolute outside targets fail FORBID_DISK_WRITE`() {
        runIsolated("relativeSymlinkBoundaryBody")
    }

    @Test
    fun `pre-existing leaf and directory symlinks fail on zero-byte open trunc chmod and unlink while NOFOLLOW and in-dir pass`() {
        runIsolated("preExistingSymlinkEscapeWriteAndMetadataBody")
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

    fun preExistingSymlinkEscapeWriteAndMetadataBody() {
        val scratchDir = Files.createTempDirectory("mazewall-pre-sym-scratch-")
        val outsideDir = Files.createTempDirectory("mazewall-pre-sym-outside-")
        val outsideFile = Files.writeString(outsideDir.resolve("live.txt"), "keep")
        val danglingOutsideTarget = outsideDir.resolve("zero-byte.txt")
        val targetInside = Files.writeString(scratchDir.resolve("inside.txt"), "ok")
        val preExistingDangle = scratchDir.resolve("pre-dangle")
        val preExistingLive = scratchDir.resolve("pre-live")
        val relLink = scratchDir.resolve("rel-ok")
        val dirSym = scratchDir.resolve("dir-sym")
        try {
            Files.createSymbolicLink(preExistingDangle, danglingOutsideTarget)
            Files.createSymbolicLink(preExistingLive, outsideFile)
            Files.createSymbolicLink(relLink, Path.of("inside.txt"))
            Files.createSymbolicLink(dirSym, outsideDir)
            val prefixes = listOf(scratchDir.toAbsolutePath().normalize().toString(), scratchDir.toRealPath().toString()).distinct()
            val writeOnlySpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("kernel-pre-symlink-escape")
                    .forbidDiskWritesOnly(true)
                    .allowFileBackedMmap(true)
                    .allowReadWritePathPrefixes(prefixes)
                    .orphanWindow(Duration.ZERO)
                    .build()

            // 1. Zero-byte openat(O_CREAT|O_WRONLY) through dangling symlink
            val zeroCreateErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(writeOnlySpec) {
                        FileOutputStream(preExistingDangle.toFile()).close()
                    }
                }
            assertTrue(
                zeroCreateErr.violations.any {
                    it.rule == ViolationRule.FORBID_DISK_WRITE && it.detail.contains("symlink escapes allowedReadWritePathPrefixes")
                },
                zeroCreateErr.message,
            )

            // 2. Zero-byte O_TRUNC through live symlink
            val truncErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(writeOnlySpec) {
                        Files.write(preExistingLive, ByteArray(0), StandardOpenOption.TRUNCATE_EXISTING)
                    }
                }
            assertTrue(
                truncErr.violations.any {
                    it.rule == ViolationRule.FORBID_DISK_WRITE && it.detail.contains("symlink escapes allowedReadWritePathPrefixes")
                },
                truncErr.message,
            )

            // 3. chmod through live symlink
            val chmodErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(writeOnlySpec) {
                        Files.setPosixFilePermissions(
                            preExistingLive,
                            setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
                        )
                    }
                }
            assertTrue(
                chmodErr.violations.any {
                    it.rule == ViolationRule.FORBID_DISK_WRITE && it.detail.contains("symlink escapes allowedReadWritePathPrefixes")
                },
                chmodErr.message,
            )

            // 4. FileChannel.open WRITE + truncate through live symlink
            val fcErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(writeOnlySpec) {
                        FileChannel.open(preExistingLive, StandardOpenOption.WRITE).use { it.truncate(0L) }
                    }
                }
            assertTrue(
                fcErr.violations.any {
                    it.rule == ViolationRule.FORBID_DISK_WRITE && it.detail.contains("symlink escapes allowedReadWritePathPrefixes")
                },
                fcErr.message,
            )

            // 5. Kernel O_NOFOLLOW open fails with IOException (-ELOOP) cleanly without false-positive
            KernelHound.assertIoBoundary(writeOnlySpec) {
                val loopEx =
                    assertThrows<IOException> {
                        Files
                            .newOutputStream(
                                preExistingDangle,
                                StandardOpenOption.CREATE,
                                StandardOpenOption.TRUNCATE_EXISTING,
                                StandardOpenOption.WRITE,
                                LinkOption.NOFOLLOW_LINKS,
                            ).close()
                    }
                assertTrue(loopEx.message.orEmpty().contains("symbolic links"), loopEx.message)
            }

            // 6. unlinkat on dangling leaf symlink inside scratch succeeds without false-positive
            KernelHound.assertIoBoundary(writeOnlySpec) {
                assertTrue(Files.deleteIfExists(preExistingDangle))
            }

            // 7. Writing through in-directory symlink passes
            KernelHound.assertIoBoundary(writeOnlySpec) {
                Files.writeString(relLink, "updated")
            }

            // 8. Pre-existing escaping symlinked parent directory fails even on unlinkat and 0-byte create
            val outsideVictim = Files.writeString(outsideDir.resolve("victim"), "x")
            val dirUnlinkErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(writeOnlySpec) {
                        Files.deleteIfExists(dirSym.resolve("victim"))
                    }
                }
            assertTrue(
                dirUnlinkErr.violations.any {
                    it.rule == ViolationRule.FORBID_DISK_WRITE && it.detail.contains("symlink escapes allowedReadWritePathPrefixes")
                },
                dirUnlinkErr.message,
            )
            Files.deleteIfExists(outsideVictim)
            val dirCreateErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(writeOnlySpec) {
                        FileOutputStream(dirSym.resolve("new.txt").toFile()).close()
                    }
                }
            assertTrue(
                dirCreateErr.violations.any {
                    it.rule == ViolationRule.FORBID_DISK_WRITE && it.detail.contains("symlink escapes allowedReadWritePathPrefixes")
                },
                dirCreateErr.message,
            )
        } finally {
            KernelHound.shutdown()
            Files.deleteIfExists(outsideDir.resolve("victim"))
            Files.deleteIfExists(outsideDir.resolve("new.txt"))
            Files.deleteIfExists(danglingOutsideTarget)
            Files.deleteIfExists(dirSym)
            Files.deleteIfExists(relLink)
            Files.deleteIfExists(preExistingLive)
            Files.deleteIfExists(preExistingDangle)
            Files.deleteIfExists(targetInside)
            Files.deleteIfExists(outsideFile)
            Files.deleteIfExists(scratchDir)
            Files.deleteIfExists(outsideDir)
        }
    }
}
