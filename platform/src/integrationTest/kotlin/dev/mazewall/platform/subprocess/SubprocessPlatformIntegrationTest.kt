package dev.mazewall.platform.subprocess

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.internal.RealNativeEngine
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdPairOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import jdk.jfr.Recording
import jdk.jfr.consumer.RecordedEvent
import jdk.jfr.consumer.RecordingFile
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

class SubprocessPlatformIntegrationTest {
    private val engine: NativeEngine = RealNativeEngine
    private val poller: SubprocessEpollPoller = SubprocessEpollPoller.shared()

    private data class SpawnedPipeChild(
        val reaper: SubprocessReaper,
        val stdin: SubprocessPipeOutputStream,
        val stdout: SubprocessPipeInputStream,
        val stderr: SubprocessPipeInputStream,
    ) : AutoCloseable {
        override fun close() {
            stdin.close()
            stdout.close()
            stderr.close()
        }
    }

    private fun launch(vararg command: String): SpawnedPipeChild {
        val (inReadRaw, inWrite) = openPipePair()
        val (outRead, outWriteRaw) = openPipePair()
        val (errRead, errWriteRaw) = openPipePair()
        val inRead = normalizeChildStdioFd(engine, inReadRaw, FileDescriptorRole.Pipe)
        val outWrite = normalizeChildStdioFd(engine, outWriteRaw, FileDescriptorRole.Pipe)
        val errWrite = normalizeChildStdioFd(engine, errWriteRaw, FileDescriptorRole.Pipe)
        setNonBlock(inWrite)
        setNonBlock(outRead)
        setNonBlock(errRead)

        return try {
            val plan =
                SubprocessFileActionsPlan(
                    workingDir = "/tmp",
                    dup2Bindings = listOf(
                        Dup2Binding(inRead.value, 0),
                        Dup2Binding(outWrite.value, 1),
                        Dup2Binding(errWrite.value, 2),
                    ),
                    closeStrategy = ChildCloseStrategy.CloseFrom(),
                )
            val pid =
                SubprocessSpawnHelper.spawn(
                    engine = engine,
                    executablePath = command.first(),
                    argvStrings = command.toList(),
                    envpStrings = listOf("PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"),
                    fileActionsPlan = plan,
                )
            val reaper = SubprocessReaper.attach(engine, poller, pid)
            SpawnedPipeChild(
                reaper = reaper,
                stdin = SubprocessPipeOutputStream(engine, poller, inWrite),
                stdout = SubprocessPipeInputStream(engine, poller, outRead),
                stderr = SubprocessPipeInputStream(engine, poller, errRead),
            )
        } finally {
            closeQuietly(inRead)
            closeQuietly(outWrite)
            closeQuietly(errWrite)
        }
    }

    private fun openPipePair(): Pair<
        FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>,
        FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>,
        > =
        NativeArena.ofConfined().use { arena ->
            val fdsOut = arena.allocate(2L * Int.SIZE_BYTES)
            engine.subprocess.pipe2(fdsOut, NativeConstants.O_CLOEXEC).getFdPairOrThrow("pipe2", FileDescriptorRole.Pipe, engine.fileSystem)
        }

    private fun setNonBlock(fd: FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>) {
        val currentFlags = engine.raw.fcntl(fd, NativeConstants.F_GETFL, 0L).getOrThrow("fcntl(F_GETFL)")
        engine.raw.fcntl(fd, NativeConstants.F_SETFL, currentFlags or NativeConstants.O_NONBLOCK).getOrThrow("fcntl(F_SETFL)")
    }

    private fun closeQuietly(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
        if (fd.isLiveForIo()) {
            fd.close(engine.fileSystem)
        }
    }

    @Test
    fun `waitFor followed by readAllBytes preserves all kernel pipe output`() {
        launch("/bin/sh", "-c", "printf hello-world").use { child ->
            child.stdin.close()
            assertEquals(0, child.reaper.waitFor())
            assertEquals("hello-world", child.stdout.readAllBytes().toString(StandardCharsets.UTF_8))
        }
    }

    @Test
    fun `large stdin payload echoes cleanly and exited child triggers Broken pipe EPIPE`() {
        val payload = ByteArray(256 * 1024) { idx -> ('a'.code + (idx % 26)).toByte() }
        launch("/bin/cat").use { child ->
            val writer = Thread.ofPlatform().start {
                child.stdin.write(payload)
                child.stdin.close()
            }
            val echoed = child.stdout.readAllBytes()
            writer.join(10_000)
            assertEquals(0, child.reaper.waitFor())
            assertArrayEquals(payload, echoed)
        }

        launch("/bin/true").use { child ->
            assertEquals(0, child.reaper.waitFor())
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            var thrown: IOException? = null
            while (System.nanoTime() < deadline && thrown == null) {
                try {
                    child.stdin.write(ByteArray(4096) { 0x58 })
                } catch (ex: IOException) {
                    thrown = ex
                }
            }
            assertEquals("Broken pipe", thrown?.message)
        }
    }

    @Test
    fun `destroyForcibly terminates process group with 137 and is no-op after reap`() {
        launch("/bin/sh", "-c", "/bin/sleep 60 & printf ready; wait").use { child ->
            val ready = child.stdout.readNBytes(5)
            assertEquals("ready", ready.toString(StandardCharsets.UTF_8))
            assertTrue(child.reaper.isAlive())
            assertTrue(child.reaper.processHandle?.isAlive == true)

            child.reaper.destroyForcibly()
            val exitCode = child.reaper.waitFor()
            assertEquals(137, exitCode)
            assertFalse(child.reaper.isAlive())

            // Repeated destroyForcibly post-reap must remain a safe no-op.
            child.reaper.destroyForcibly()
            child.reaper.destroy()
        }
    }

    @Test
    fun `unread stderr pipe completes without busy spin and onExit never runs on epoll thread`() {
        val completionThread = CompletableFuture<String>()
        launch("/bin/sh", "-c", "echo quiet-err 1>&2").use { child ->
            child.reaper.onExitFuture().thenAccept {
                completionThread.complete(Thread.currentThread().name)
            }
            assertEquals(0, child.reaper.waitFor())
            val callbackName = completionThread.get(5, TimeUnit.SECONDS)
            assertNotEquals("mazewall-subprocess-epoll", callbackName)
        }
    }

    @Test
    fun `virtual threads do not pin carrier across concurrent subprocess launches and pipe IO`() {
        // Warm up cold JVM classloading and ConcurrentHashMap$CounterCell under contention.
        val warmupFutures =
            (0 until 8).map { idx ->
                val future = CompletableFuture<Unit>()
                Thread.ofVirtual().start {
                    try {
                        val payload = "warmup-$idx\n"
                        launch("/bin/sh", "-c", "sleep 0.02; cat").use { child ->
                            child.stdin.write(payload.toByteArray(StandardCharsets.UTF_8))
                            child.stdin.close()
                            assertEquals(payload, child.stdout.readAllBytes().toString(StandardCharsets.UTF_8))
                            assertEquals(0, child.reaper.waitFor())
                        }
                        future.complete(Unit)
                    } catch (failure: Throwable) {
                        future.completeExceptionally(failure)
                    }
                }
                future
            }
        warmupFutures.forEach { it.get(10, TimeUnit.SECONDS) }

        val jfrPath = Files.createTempFile("mazewall-vt-pinning", ".jfr")
        try {
            Recording().use { recording ->
                recording.enable("jdk.VirtualThreadPinned").withThreshold(Duration.ZERO)
                recording.start()
                // Trigger JFR's lazy jdk.internal.event.ThrowableTracer <clinit> on this platform thread
                // before virtual threads allocate leak-tracking Throwables inside NativeArena.ofConfined().
                checkNotNull(Throwable("jfr-warmup").message)

                val futures =
                    (0 until 20).map { index ->
                        val future = CompletableFuture<Unit>()
                        Thread.ofVirtual().start {
                            try {
                                val message = "vt-$index-payload\n"
                                launch("/bin/cat").use { child ->
                                    child.stdin.write(message.toByteArray(StandardCharsets.UTF_8))
                                    child.stdin.close()
                                    val output = child.stdout.readAllBytes().toString(StandardCharsets.UTF_8)
                                    assertEquals(message, output)
                                    assertEquals(0, child.reaper.waitFor())
                                }
                                future.complete(Unit)
                            } catch (failure: Throwable) {
                                future.completeExceptionally(failure)
                            }
                        }
                        future
                    }
                futures.forEach { it.get(30, TimeUnit.SECONDS) }

                recording.stop()
                recording.dump(jfrPath)
            }

            val pinnedInSubprocess = mutableListOf<RecordedEvent>()
            RecordingFile.readAllEvents(jfrPath).forEach { event ->
                if (event.eventType.name == "jdk.VirtualThreadPinned") {
                    val hasSubprocessFrame =
                        event.stackTrace?.frames?.any { frame ->
                            frame.method
                                ?.type
                                ?.name
                                ?.startsWith("dev.mazewall.platform.subprocess") == true
                        } == true
                    if (hasSubprocessFrame) {
                        pinnedInSubprocess += event
                    }
                }
            }
            assertTrue(
                pinnedInSubprocess.isEmpty(),
                "Expected zero VirtualThreadPinned events in dev.mazewall.platform.subprocess, got $pinnedInSubprocess",
            )
        } finally {
            Files.deleteIfExists(jfrPath)
        }
    }

    @Test
    fun `posix_spawn missing executable reports ENOENT directly`() {
        val plan = SubprocessFileActionsPlan("/tmp", emptyList(), ChildCloseStrategy.CloseFrom())
        val ex = assertThrows<IOException> {
            SubprocessSpawnHelper.spawn(
                engine = engine,
                executablePath = "/nonexistent-mazewall-binary-check",
                argvStrings = listOf("/nonexistent-mazewall-binary-check"),
                envpStrings = listOf("LANG=C.UTF-8"),
                fileActionsPlan = plan,
            )
        }
        assertTrue(ex.message!!.contains("ENOENT"))
    }
}
