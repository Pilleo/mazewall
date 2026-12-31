package dev.mazewall.platform

import dev.mazewall.ffi.DecodedOpenFlags
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.OpenFlagBit
import dev.mazewall.platform.cgroup.CgroupV2Controller
import dev.mazewall.platform.cgroup.CgroupV2UnavailableException
import dev.mazewall.platform.daemon.StepOutcome
import dev.mazewall.platform.fd.FdEpoch
import dev.mazewall.platform.seccomp.daemon.SeccompDaemonMainShell
import dev.mazewall.platform.subprocess.NoFollowTreeDelete
import dev.mazewall.platform.subprocess.UninterruptibleWait
import dev.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.FileSystemException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.assertFailsWith

class PlatformSubstrateTest {
    @Test
    fun `StepOutcome pairs next state with ordered effects`() {
        val outcome = StepOutcome.of(state = 2, "a", "b")
        assertEquals(2, outcome.state)
        assertEquals(listOf("a", "b"), outcome.effects)
        assertEquals(emptyList<String>(), StepOutcome.stay<Int, String>(2).effects)
    }

    @Test
    fun `UninterruptibleWait retries after interrupt and restores flag`() {
        val attempts = AtomicInteger()
        try {
            UninterruptibleWait.await {
                if (attempts.incrementAndGet() == 1) {
                    throw InterruptedException("spurious")
                }
            }
            assertEquals(2, attempts.get())
            assertTrue(Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
        }
    }

    @Test
    fun `UninterruptibleWait awaitBounded returns false on timeout`() {
        val done = UninterruptibleWait.awaitBounded(timeoutMillis = 10L) { false }
        assertFalse(done)
    }

    @Test
    fun `NoFollowTreeDelete removes tree without following symlink target`(
        @TempDir tempDir: Path,
    ) {
        val targetDir = Files.createDirectory(tempDir.resolve("target"))
        val sentinel = Files.writeString(targetDir.resolve("keep.txt"), "safe")
        val tree = Files.createDirectory(tempDir.resolve("tree"))
        Files.writeString(tree.resolve("leaf.txt"), "gone")
        Files.createSymbolicLink(tree.resolve("escape"), targetDir)

        NoFollowTreeDelete.deleteRecursively(tree)

        assertFalse(Files.exists(tree))
        assertTrue(Files.exists(sentinel))
    }

    @Test
    fun `CgroupV2Controller validates subtree_control and rejects missing or symlink root`(
        @TempDir tempDir: Path,
    ) {
        val controller = CgroupV2Controller()
        val realRoot = Files.createDirectory(tempDir.resolve("cgroup-root"))
        Files.writeString(realRoot.resolve("cgroup.subtree_control"), "memory pids\n", StandardCharsets.UTF_8)

        val enabled = controller.validateDelegatedRoot(realRoot, setOf("memory", "pids"))
        assertEquals(setOf("memory", "pids"), enabled)

        assertFailsWith<CgroupV2UnavailableException> {
            controller.validateDelegatedRoot(realRoot, setOf("cpu"))
        }

        val link = Files.createSymbolicLink(tempDir.resolve("link-root"), realRoot)
        assertFailsWith<CgroupV2UnavailableException> {
            controller.validateDelegatedRoot(link, emptySet())
        }
    }

    @Test
    fun `CgroupV2Controller retries EBUSY until deletion succeeds`(
        @TempDir tempDir: Path,
    ) {
        val groupDir = Files.createDirectory(tempDir.resolve("worker-1"))
        val clock = AtomicLong(0L)
        val deletes = AtomicInteger(0)
        val controller =
            CgroupV2Controller(
                readProcs = { "" },
                deleteDirectory = { path ->
                    if (deletes.incrementAndGet() < 3) {
                        throw FileSystemException(path.toString(), null, "Device or resource busy")
                    }
                    Files.deleteIfExists(path)
                },
                sleepMillis = { ms -> clock.addAndGet(ms * 1_000_000L) },
                nanoClock = clock::get,
                releaseTimeoutMs = 200L,
                releasePollIntervalMs = 10L,
            )

        controller.releaseDirectory(groupDir)

        assertEquals(3, deletes.get())
        assertFalse(Files.exists(groupDir))
    }

    @Test
    fun `CgroupV2Controller fails closed when EBUSY persists past deadline`(
        @TempDir tempDir: Path,
    ) {
        val groupDir = tempDir.resolve("worker-busy")
        val clock = AtomicLong(0L)
        val controller =
            CgroupV2Controller(
                readProcs = { "" },
                deleteDirectory = { path ->
                    throw FileSystemException(path.toString(), null, "Device or resource busy")
                },
                sleepMillis = { ms -> clock.addAndGet(ms * 1_000_000L) },
                nanoClock = clock::get,
                releaseTimeoutMs = 25L,
                releasePollIntervalMs = 10L,
            )

        assertFailsWith<CgroupV2UnavailableException> {
            controller.releaseDirectory(groupDir)
        }
    }

    @Test
    fun `SeccompDaemonMainShell reports failure removes hook and invokes exit callback`() {
        val errBuf = ByteArrayOutputStream()
        var exitCode = -1
        var hookRemoved = false
        SeccompDaemonMainShell.run(
            args = arrayOf("--bad"),
            stderr = PrintStream(errBuf, true, StandardCharsets.UTF_8),
            installShutdownHook = { _ -> { hookRemoved = true } },
            execute = { _, _ -> throw IllegalStateException("boom") },
            onExit = { code -> exitCode = code },
        )
        assertEquals(1, exitCode)
        assertTrue(hookRemoved)
        assertTrue(errBuf.toString(StandardCharsets.UTF_8).contains("boom"))
    }

    @Test
    fun `DecodedOpenFlags treats O_APPEND as write even with O_RDONLY`() {
        val decoded = DecodedOpenFlags.decode(NativeConstants.O_RDONLY.toLong() or NativeConstants.O_APPEND.toLong(), Arch.AMD64)
        assertTrue(OpenFlagBit.APPEND in decoded.flags)
        assertTrue(decoded.isWrite)
    }

    @Test
    fun `Arch rejects unknown architectures with UnsupportedOperationException`() {
        val currentErr = assertFailsWith<dev.mazewall.platform.syscall.UnsupportedArchitectureException> { Arch.current("riscv64") }
        assertTrue(currentErr.message!!.contains("riscv64"))
        val auditErr = assertFailsWith<dev.mazewall.platform.syscall.UnsupportedArchitectureException> { Arch.fromAudit(0) }
        assertTrue(auditErr.message!!.contains("0"))
    }

    @Test
    fun `FdEpoch records currentTestDisplayName when leakAudit is enabled`() {
        val prevAudit = System.getProperty("mazewall.leakAudit")
        val prevTest = FdEpoch.currentTestDisplayName
        val fd = 49_999
        var gen = 0L
        try {
            System.setProperty("mazewall.leakAudit", "true")
            FdEpoch.currentTestDisplayName = "PlatformSubstrateTest#recordsName"
            gen = FdEpoch.adoptKernelReuse(fd, synthetic = true)
            val entry = FdEpoch.snapshotOwned().firstOrNull { it.fd == fd && it.generation == gen }
            assertEquals("PlatformSubstrateTest#recordsName", entry?.testDisplayName)
        } finally {
            if (gen != 0L) FdEpoch.retire(fd, gen)
            FdEpoch.currentTestDisplayName = prevTest
            if (prevAudit == null) System.clearProperty("mazewall.leakAudit") else System.setProperty("mazewall.leakAudit", prevAudit)
        }
    }
}
