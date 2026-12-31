package dev.mazewall.landlock

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.ProcessLockdown
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class ProcessWriteAllowlistIntegrationTest : BaseIntegrationTest() {
    @Test
    @EnabledIfLinuxAndSupported
    fun `write allowlist restricts writes across threads while preserving reads`(
        @TempDir tempDir: Path,
    ) {
        val abi = Landlock.getAbiVersion()
        assumeTrue(Landlock.isSupported() && abi >= 1, "Landlock is not active on this kernel")

        val allowedDir = Files.createDirectory(tempDir.resolve("allowed"))
        val deniedDir = Files.createDirectory(tempDir.resolve("denied"))
        val readableFile = Files.writeString(tempDir.resolve("readable.txt"), "still-readable")

        IsolatedProcessTester.runIsolatedMethod(
            javaClass.name,
            "verifyWriteAllowlistAndReadUnrestricted",
            allowedDir.toString(),
            deniedDir.toString(),
            readableFile.toString(),
        )

        assertTrue(Files.exists(allowedDir.resolve("from-main.txt")))
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `write allowlist with denyExecute blocks binary execve`(
        @TempDir tempDir: Path,
    ) {
        val abi = Landlock.getAbiVersion()
        assumeTrue(Landlock.isSupported() && abi >= 1, "Landlock is not active on this kernel")

        val script = tempDir.resolve("hello.sh")
        Files.writeString(script, "#!/bin/sh\necho hi\n")
        Files.setPosixFilePermissions(script, PosixFilePermissions.fromString("rwxr-xr-x"))

        IsolatedProcessTester.runIsolatedMethod(
            javaClass.name,
            "verifyDenyExecuteBlocksExecve",
            script.toString(),
        )
    }

    fun verifyWriteAllowlistAndReadUnrestricted(
        allowedDirArg: String,
        deniedDirArg: String,
        readableFileArg: String,
    ) {
        val abi = Landlock.getAbiVersion()
        val supportsTsync = abi >= LandlockWriteAllowlist.ABI_TSYNC
        val supportsNet = abi >= LandlockRules.ABI_NET
        val allowedDir = Path.of(allowedDirArg)
        val deniedDir = Path.of(deniedDirArg)
        val readableFile = Path.of(readableFileArg)

        val siblingReady = CountDownLatch(1)
        val lockdownInstalled = CountDownLatch(1)
        val siblingFailure = AtomicReference<Throwable?>()
        val preExistingSibling =
            Thread.ofPlatform().name("pre-allowlist-sibling").start {
                try {
                    siblingReady.countDown()
                    check(lockdownInstalled.await(WAIT_SECONDS, TimeUnit.SECONDS))
                    if (supportsTsync) {
                        assertEquals("still-readable", Files.readString(readableFile))
                        Files.writeString(allowedDir.resolve("from-pre-sibling.txt"), "ok")
                        assertFailsWith<AccessDeniedException> {
                            Files.writeString(deniedDir.resolve("blocked-pre-sibling.txt"), "no")
                        }
                    }
                } catch (t: Throwable) {
                    siblingFailure.compareAndSet(null, t)
                }
            }
        assertTrue(siblingReady.await(WAIT_SECONDS, TimeUnit.SECONDS))

        val writableSet = linkedSetOf(allowedDir, Path.of("/dev/stdout"), Path.of("/dev/stderr"))
        if (Files.exists(Path.of("/dev/null"))) {
            writableSet.add(Path.of("/dev/null"))
        }

        val receipt =
            ProcessLockdown
                .builder(ProcessLockdown.Preset.MAZEWALL)
                .allowWritesOnlyUnder(writableSet)
                .apply { if (supportsNet) denyTcpBind() }
                .landlockScope(
                    if (supportsTsync) {
                        ProcessLockdown.LandlockProcessScope.PROCESS_WIDE_TSYNC
                    } else {
                        ProcessLockdown.LandlockProcessScope.CALLING_THREAD_ONLY
                    },
                ).install()
        val landlock = checkNotNull(receipt.landlock)
        assertEquals(abi, landlock.abiVersion)
        assertEquals(supportsTsync, landlock.processWide)
        assertEquals(supportsNet, landlock.deniedTcpBind)
        lockdownInstalled.countDown()

        preExistingSibling.join(TimeUnit.SECONDS.toMillis(WAIT_SECONDS))
        assertTrue(!preExistingSibling.isAlive)
        siblingFailure.get()?.let { throw it }

        assertEquals("still-readable", Files.readString(readableFile))
        Files.writeString(allowedDir.resolve("from-main.txt"), "ok")
        assertFailsWith<AccessDeniedException> {
            Files.writeString(deniedDir.resolve("blocked-main.txt"), "no")
        }

        if (supportsNet) {
            assertFailsWith<IOException> {
                ServerSocket(0, 1, InetAddress.getLoopbackAddress()).close()
            }
        }

        val childFailure = AtomicReference<Throwable?>()
        val postChild =
            Thread.ofPlatform().name("post-allowlist-child").start {
                try {
                    assertEquals("still-readable", Files.readString(readableFile))
                    assertFailsWith<AccessDeniedException> {
                        Files.writeString(deniedDir.resolve("blocked-child.txt"), "no")
                    }
                } catch (t: Throwable) {
                    childFailure.compareAndSet(null, t)
                }
            }
        postChild.join(TimeUnit.SECONDS.toMillis(WAIT_SECONDS))
        assertTrue(!postChild.isAlive)
        childFailure.get()?.let { throw it }
    }

    fun verifyDenyExecuteBlocksExecve(scriptPathArg: String) {
        val supportsTsync = Landlock.getAbiVersion() >= LandlockWriteAllowlist.ABI_TSYNC
        LandlockWriteAllowlist.install(
            ProcessLockdown.LandlockSpec(
                denyExecute = true,
                scope =
                    if (supportsTsync) {
                        ProcessLockdown.LandlockProcessScope.PROCESS_WIDE_TSYNC
                    } else {
                        ProcessLockdown.LandlockProcessScope.CALLING_THREAD_ONLY
                    },
            ),
        )
        val failure =
            assertFailsWith<IOException> {
                ProcessBuilder(scriptPathArg).start()
            }
        val msg = failure.message.orEmpty()
        assertTrue(
            msg.contains("Permission denied", ignoreCase = true) || msg.contains("error=13"),
            "Expected Landlock EACCES / Permission denied, got: $msg",
        )
    }

    private companion object {
        const val WAIT_SECONDS: Long = 10L
    }
}
