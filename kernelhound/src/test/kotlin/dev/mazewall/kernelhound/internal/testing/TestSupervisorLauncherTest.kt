@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.memory.writeByte
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeShort
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.platform.fd.close
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.util.ArrayDeque

class TestSupervisorLauncherTest {
    @Test
    fun `startInputStreamPump detects daemon ready sentinel and caps diagnostic ring`() {
        val lock = Any()
        val lines = ArrayDeque<String>()
        val payload =
            buildString {
                repeat(70) { idx -> append("line-$idx\n") }
                append(TestSupervisorDaemonMain.DAEMON_READY_SENTINEL).append('\n')
                append("after-ready\n")
            }
        val pump = TestSupervisorLauncher.startInputStreamPump(ByteArrayInputStream(payload.toByteArray(StandardCharsets.UTF_8)), lock, lines)
        pump.thread.join(2_000L)
        assertTrue(pump.readinessObserved.get())
        assertEquals(0L, pump.ready.count)
        assertEquals(64, lines.size)
        assertEquals("after-ready", lines.last)
        TestSupervisorLauncher.awaitReadyOrThrow(
            isAlive = { true },
            exitCode = { 0 },
            pump = pump,
            diagLock = lock,
            diagLines = lines,
        )
    }

    @Test
    fun `startInputStreamPump handles EOF and IOException cleanly without marking ready`() {
        val lock = Any()
        val lines = ArrayDeque<String>()
        val eofPump = TestSupervisorLauncher.startInputStreamPump(ByteArrayInputStream("boot failed\n".toByteArray(StandardCharsets.UTF_8)), lock, lines)
        eofPump.thread.join(2_000L)
        assertFalse(eofPump.readinessObserved.get())
        assertEquals(0L, eofPump.ready.count)
        val deadErr =
            assertThrows(IllegalStateException::class.java) {
                TestSupervisorLauncher.awaitReadyOrThrow(
                    isAlive = { false },
                    exitCode = { 42 },
                    pump = eofPump,
                    diagLock = lock,
                    diagLines = lines,
                )
            }
        assertTrue(deadErr.message.orEmpty().contains("exitCode=42"))
        assertTrue(deadErr.message.orEmpty().contains("boot failed"))

        val aliveErr =
            assertThrows(IllegalStateException::class.java) {
                TestSupervisorLauncher.awaitReadyOrThrow(
                    isAlive = { true },
                    exitCode = { 0 },
                    pump = eofPump,
                    diagLock = lock,
                    diagLines = lines,
                )
            }
        assertTrue(aliveErr.message.orEmpty().contains("still alive"))

        val ioPump = TestSupervisorLauncher.startInputStreamPump(failingInputStream(), lock, lines)
        ioPump.thread.join(2_000L)
        assertFalse(ioPump.readinessObserved.get())
        assertEquals(0L, ioPump.ready.count)
    }

    @Test
    fun `startStderrPump collects lines and ignores IOException on stream close`() {
        val lock = Any()
        val lines = ArrayDeque<String>()
        val errThread = TestSupervisorLauncher.startStderrPump(ByteArrayInputStream("warn-1\nwarn-2\n".toByteArray(StandardCharsets.UTF_8)), lock, lines)
        errThread.join(2_000L)
        assertEquals(listOf("warn-1", "warn-2"), lines.toList())

        val failThread = TestSupervisorLauncher.startStderrPump(failingInputStream(), lock, lines)
        failThread.join(2_000L)
        assertEquals(2, lines.size)
    }

    @Test
    fun `isBpfOnlyDaemonOptInEnabled matches exact true string only`() {
        val prev = System.getProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP)
        try {
            System.clearProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP)
            assertFalse(TestProfilerRuntime.isBpfOnlyDaemonOptInEnabled())
            System.setProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP, "false")
            assertFalse(TestProfilerRuntime.isBpfOnlyDaemonOptInEnabled())
            System.setProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP, "TRUE")
            assertFalse(TestProfilerRuntime.isBpfOnlyDaemonOptInEnabled())
            System.setProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP, "true")
            assertTrue(TestProfilerRuntime.isBpfOnlyDaemonOptInEnabled())
        } finally {
            if (prev == null) {
                System.clearProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP)
            } else {
                System.setProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP, prev)
            }
        }
    }

    @Test
    fun `isLinuxOs and skipOrFalse honor KernelHound runtime environment`() {
        val expectedLinux =
            System
                .getProperty("os.name")
                .orEmpty()
                .lowercase(java.util.Locale.ROOT)
                .contains("linux")
        assertEquals(expectedLinux, TestSupervisorLauncher.isLinuxOs())
        assertThrows(org.opentest4j.TestAbortedException::class.java) {
            TestSupervisorLauncher.skipOrFalse("unsupported")
        }
        assertEquals(0L, KernelHound.currentScopeId())
    }

    @Test
    fun `TestProfilerHandshakeWire sends hello and validates READY_ACK over unix stream pair`() {
        val native =
            dev.mazewall.platform.engine.LinuxNative
                .snapshot()
        val (parentSock, childSock) =
            dev.mazewall.ffi.networking.SeqpacketSocket
                .createStreamPair(native)
        var childThread: Thread? = null
        val childFailure =
            java.util.concurrent.atomic
                .AtomicReference<Throwable?>(null)
        try {
            val started =
                Thread
                    .ofPlatform()
                    .daemon(true)
                    .start {
                        try {
                            dev.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                                val pfd = arena.allocate(dev.mazewall.ffi.Layouts.POLLFD_SIZE, 8L)
                                pfd.writeInt(dev.mazewall.ffi.Layouts.POLLFD_FD_OFFSET, childSock.value)
                                val buf = arena.allocate(TestSupervisorProtocol.HELLO_SIZE_BYTES.toLong())
                                dev.mazewall.platform.socket.SocketIo
                                    .readFully(
                                        native.memory,
                                        childSock,
                                        buf,
                                        TestSupervisorProtocol.HELLO_SIZE_BYTES.toLong(),
                                        dev.mazewall.platform.lifecycle.Deadline
                                            .afterMillis(2_000L),
                                    ) { timeoutMs ->
                                        pfd.writeShort(dev.mazewall.ffi.Layouts.POLLFD_EVENTS_OFFSET, dev.mazewall.ffi.NativeConstants.POLLIN)
                                        pfd.writeShort(dev.mazewall.ffi.Layouts.POLLFD_REVENTS_OFFSET, 0)
                                        native.raw.poll(pfd, 1L, timeoutMs)
                                    }.getOrThrow("read hello")
                                val raw = ByteArray(TestSupervisorProtocol.HELLO_SIZE_BYTES)
                                dev.mazewall.ffi.memory.ManagedSegment
                                    .copy(buf, 0L, raw, 0, raw.size)
                                val hello = TestSupervisorProtocol.decodeHello(raw)
                                assertEquals(11, hello.inspectorTid)
                                assertEquals(22, hello.samplerTid)
                                assertEquals(33, hello.jimageFd)
                                val ack = arena.allocate(1L)
                                ack.writeByte(0L, TestSupervisorProtocol.READY_ACK_BYTE)
                                dev.mazewall.platform.socket.SocketIo
                                    .writeFully(native.memory, childSock, ack, 1L)
                                    .getOrThrow("write ack")
                            }
                        } catch (t: Throwable) {
                            childFailure.set(t)
                        }
                    }
            childThread = started
            TestProfilerHandshakeWire.sendHello(native, parentSock, inspectorTid = 11, samplerTid = 22, jimageFd = 33)
            TestProfilerHandshakeWire.awaitReadyAck(native, parentSock)
            started.join(2_000L)
            assertFalse(started.isAlive)
            childFailure.get()?.let { throw it }
        } finally {
            dev.mazewall.platform.fd.ResourceRetirement().apply {
                attempt {
                    if (parentSock.isLiveForIo()) {
                        parentSock.close(native.fileSystem)
                    }
                }
                attempt {
                    childThread?.join(2_000L)
                }
                attempt {
                    if (childSock.isLiveForIo()) {
                        childSock.close(native.fileSystem)
                    }
                }
                finish()
            }
        }
    }

    @Test
    fun `awaitReadyOrThrow joins stderrThread briefly on fast stdout EOF`() {
        val lock = Any()
        val lines = ArrayDeque<String>()
        val eofPump = TestSupervisorLauncher.startInputStreamPump(ByteArrayInputStream(ByteArray(0)), lock, lines)
        eofPump.thread.join(2_000L)
        assertFalse(eofPump.readinessObserved.get())
        assertEquals(0L, eofPump.ready.count)

        val releaseStderr = java.util.concurrent.CountDownLatch(1)
        val caller = Thread.currentThread()
        val delayedStderr = delayedLineInputStream(releaseStderr, "Daemon failed: early boom\n")
        val stderrThread = TestSupervisorLauncher.startStderrPump(delayedStderr, lock, lines)
        val releaser =
            Thread
                .ofPlatform()
                .daemon(true)
                .start {
                    val deadline = System.nanoTime() + 1_000_000_000L
                    while (System.nanoTime() < deadline) {
                        if (caller.state == Thread.State.TIMED_WAITING) {
                            break
                        }
                        Thread.onSpinWait()
                    }
                    releaseStderr.countDown()
                }
        try {
            val err =
                assertThrows(IllegalStateException::class.java) {
                    TestSupervisorLauncher.awaitReadyOrThrow(
                        isAlive = { false },
                        exitCode = { 7 },
                        pump = eofPump,
                        diagLock = lock,
                        diagLines = lines,
                        stderrThread = stderrThread,
                    )
                }
            assertTrue(err.message.orEmpty().contains("exitCode=7"))
            assertTrue(
                err.message.orEmpty().contains("Daemon failed: early boom"),
                "Expected delayed stderr diagnostic line, got: ${err.message}",
            )
        } finally {
            releaseStderr.countDown()
            releaser.join(2_000L)
            stderrThread.join(2_000L)
        }
    }

    @Test
    fun `joinPumpThreadsWithDeferredInterrupt completes bounded joins and restores interrupt flag`() {
        val releasePumps = java.util.concurrent.CountDownLatch(1)
        val pumpsStarted = java.util.concurrent.CountDownLatch(2)
        val enteredJoin = java.util.concurrent.CountDownLatch(1)
        val pump1Finished =
            java.util.concurrent.atomic
                .AtomicBoolean(false)
        val pump2Finished =
            java.util.concurrent.atomic
                .AtomicBoolean(false)
        val interruptedAfter =
            java.util.concurrent.atomic
                .AtomicBoolean(false)
        val pump1AliveAfter =
            java.util.concurrent.atomic
                .AtomicBoolean(true)
        val pump2AliveAfter =
            java.util.concurrent.atomic
                .AtomicBoolean(true)
        val callerFailure =
            java.util.concurrent.atomic
                .AtomicReference<Throwable?>(null)

        val pump1 =
            Thread.ofPlatform().daemon(true).start {
                pumpsStarted.countDown()
                releasePumps.await(2_000L, java.util.concurrent.TimeUnit.MILLISECONDS)
                pump1Finished.set(true)
            }
        val pump2 =
            Thread.ofPlatform().daemon(true).start {
                pumpsStarted.countDown()
                releasePumps.await(2_000L, java.util.concurrent.TimeUnit.MILLISECONDS)
                pump2Finished.set(true)
            }
        assertTrue(pumpsStarted.await(2_000L, java.util.concurrent.TimeUnit.MILLISECONDS))

        val caller =
            Thread.ofPlatform().daemon(true).start {
                try {
                    Thread.currentThread().interrupt()
                    enteredJoin.countDown()
                    TestSupervisorLauncher.joinPumpThreadsWithDeferredInterrupt(
                        stdoutThread = pump1,
                        stderrThread = pump2,
                        timeoutMs = 2_000L,
                    )
                    pump1AliveAfter.set(pump1.isAlive)
                    pump2AliveAfter.set(pump2.isAlive)
                    interruptedAfter.set(Thread.currentThread().isInterrupted)
                } catch (t: Throwable) {
                    callerFailure.set(t)
                } finally {
                    Thread.interrupted()
                }
            }
        val releaser =
            Thread.ofPlatform().daemon(true).start {
                enteredJoin.await(2_000L, java.util.concurrent.TimeUnit.MILLISECONDS)
                val deadline = System.nanoTime() + 1_000_000_000L
                while (System.nanoTime() < deadline) {
                    if (caller.state == Thread.State.TIMED_WAITING) {
                        break
                    }
                    Thread.onSpinWait()
                }
                releasePumps.countDown()
            }
        try {
            caller.join(2_000L)
            assertFalse(caller.isAlive, "Caller thread did not finish teardown join")
            callerFailure.get()?.let { throw it }
            assertFalse(pump1AliveAfter.get(), "stdout pump must have been joined before return")
            assertFalse(pump2AliveAfter.get(), "stderr pump must have been joined before return")
            assertTrue(pump1Finished.get(), "stdout pump must have completed")
            assertTrue(pump2Finished.get(), "stderr pump must have completed")
            assertTrue(interruptedAfter.get(), "interrupt flag must be restored after deferred teardown joins")
        } finally {
            releasePumps.countDown()
            releaser.join(2_000L)
            pump1.join(2_000L)
            pump2.join(2_000L)
            caller.join(2_000L)
        }

        var secondStepRan = false
        var interruptedDuringSecondStep = true
        try {
            TestSupervisorLauncher.runWithDeferredInterrupt { runInterruptible ->
                runInterruptible { throw InterruptedException("mid-join") }
                runInterruptible {
                    interruptedDuringSecondStep = Thread.currentThread().isInterrupted
                    secondStepRan = true
                }
            }
            assertTrue(secondStepRan, "Second cleanup step must still run after mid-step InterruptedException")
            assertFalse(interruptedDuringSecondStep, "Interrupt flag must remain cleared until deferred teardown exit")
            assertTrue(Thread.currentThread().isInterrupted, "Interrupt flag must be restored after deferred teardown exit")
        } finally {
            Thread.interrupted()
        }
        TestSupervisorLauncher.joinPumpThreadsWithDeferredInterrupt(stdoutThread = null, stderrThread = null)
    }

    @Test
    fun `registerShutdownHook and detachShutdownHook unregister hook cleanly`() {
        val hook = Thread {}
        TestSupervisorLauncher.registerShutdownHook(hook)
        TestSupervisorLauncher.detachShutdownHook(hook)
        assertFalse(Runtime.getRuntime().removeShutdownHook(hook))
    }

    @Test
    fun `runLaunchWithRollback preserves primary startup failure and promotes rollback Error`() {
        val primary = IllegalStateException("primary startup failure")
        val rollbackFailure = RuntimeException("cleanup failed")
        val thrown =
            assertThrows(IllegalStateException::class.java) {
                TestSupervisorLauncher.runLaunchWithRollback<Unit>(
                    action = { throw primary },
                    cleanup = { throw rollbackFailure },
                )
            }
        assertTrue(thrown === primary, "Primary startup exception must not be masked by rollback failure")
        assertTrue(thrown.suppressed.any { it === rollbackFailure }, "Rollback failure must attach as suppressed")

        val nonFatalPrimary = IllegalStateException("non-fatal startup failure")
        val fatalRollback = AssertionError("fatal rollback error")
        val promoted =
            assertThrows(AssertionError::class.java) {
                TestSupervisorLauncher.runLaunchWithRollback<Unit>(
                    action = { throw nonFatalPrimary },
                    cleanup = { throw fatalRollback },
                )
            }
        assertTrue(promoted === fatalRollback, "Fatal Error from rollback must take precedence over non-Error primary")
        assertTrue(promoted.suppressed.any { it === nonFatalPrimary }, "Primary failure must be preserved as suppressed")
    }

    private fun delayedLineInputStream(
        release: java.util.concurrent.CountDownLatch,
        text: String,
    ): InputStream {
        val bytes = ByteArrayInputStream(text.toByteArray(StandardCharsets.UTF_8))
        return object : InputStream() {
            private var released = false

            private fun awaitRelease() {
                if (!released) {
                    release.await(2_000L, java.util.concurrent.TimeUnit.MILLISECONDS)
                    released = true
                }
            }

            override fun read(): Int {
                awaitRelease()
                return bytes.read()
            }

            override fun read(
                b: ByteArray,
                off: Int,
                len: Int,
            ): Int {
                awaitRelease()
                return bytes.read(b, off, len)
            }
        }
    }

    private fun failingInputStream(): InputStream =
        object : InputStream() {
            override fun read(): Int = throw IOException("simulated close")
        }
}
