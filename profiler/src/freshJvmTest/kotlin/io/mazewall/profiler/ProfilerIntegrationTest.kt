package io.mazewall.profiler.api

import io.mazewall.enforcer.api.BaseIntegrationTest
import io.mazewall.enforcer.api.NeedsFreshJvm
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.ProcessPolicyBuilder
import io.mazewall.ffi.memory.ConfinedSegment
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeFileSystem
import io.mazewall.platform.engine.NativeMemory
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.compiler.BobCompiler
import io.mazewall.testing.awaitCondition
import io.mazewall.testing.awaitOrFail
import org.junit.jupiter.api.Test
import java.io.File
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertTrue

@NeedsFreshJvm
class ProfilerIntegrationTest : BaseIntegrationTest() {
    @Test
    fun `actual native CONNECT survives helper and daemon frames as an endpoint`() {
        assertNativeConnect(false)
    }

    @Test
    fun `first process-wide network profile completes in a cold owned JVM`() {
        io.mazewall.enforcer.api.IsolatedProcessTester
            .runIsolatedMethod(javaClass.name, "processWideNetworkBody")
    }

    fun processWideNetworkBody() = assertNativeConnect(true)

    private fun assertNativeConnect(processWide: Boolean) {
        val loopback = java.net.InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        java.net.ServerSocket(0, 1, loopback).use { server ->
            server.soTimeout = 15_000
            val accepted = java.util.concurrent.CompletableFuture<Int>()
            val peer = Thread {
                try {
                    server.accept().use { accepted.complete(it.getInputStream().read()) }
                } catch (failure: Exception) {
                    accepted.completeExceptionally(failure)
                }
            }
            peer.start()
            try {
                val result = Profiler.profile(processWide = processWide, captureStackTraces = false) {
                    java.net.Socket(java.net.Proxy.NO_PROXY).use { socket ->
                        socket.connect(java.net.InetSocketAddress(loopback, server.localPort), 5_000)
                        socket.getOutputStream().write(42)
                    }
                }
                assertEquals(42, accepted.get(15, TimeUnit.SECONDS))
                assertTrue(
                    result.behavior.connects.contains(NetworkEndpoint("127.0.0.1", server.localPort)),
                    "Actual destination must survive both native evidence boundaries: ${result.behavior.connects}",
                )
                assertTrue(result.coverage.complete, "Observed native network work must drain with decoded destinations: ${result.coverage.warnings}")
            } finally {
                server.close()
                peer.join(15_000)
                kotlin.test.assertFalse(peer.isAlive)
            }
        }
    }

    companion object {
        @org.junit.jupiter.api.AfterAll
        @JvmStatic
        fun tearDownAll() {
            ProfilerTestCleanup.shutdownAndStopDaemon()
        }
    }

    private fun awaitLogs(
        wrapped: Profiler.ProfilerExecutorWrapper,
        expectedCountAtLeast: Int,
    ) {
        awaitCondition(description = "profiler recorded at least $expectedCountAtLeast events") {
            wrapped.recentLogs.size >= expectedCountAtLeast
        }
    }

    private fun awaitStackProfiles(
        wrapped: Profiler.ProfilerExecutorWrapper,
        expectedCountAtLeast: Int,
    ) {
        awaitCondition(description = "profiler recorded at least $expectedCountAtLeast stack profiles") {
            wrapped.recentStackProfiles.size >= expectedCountAtLeast
        }
    }

    @Test
    fun `retired native producer retains a complete stream before explicit session close`() {
        val closed = CountDownLatch(1)
        val actual = LinuxNative.snapshot()
        val native = object : NativeEngine by actual {
            override val fileSystem = object : NativeFileSystem by actual.fileSystem {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    actual.fileSystem.close(fd).also { closed.countDown() }
            }
        }
        val runtime = ProfilerRuntime.default().copy(native = native)
        val service = ProfilerService(runtime)
        val raw = Executors.newSingleThreadExecutor()
        val wrapped = service.wrap(
            raw,
            false,
            ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build(),
        )
        try {
            assertTrue(wrapped.submit(Callable { File("/etc/hostname").readText() }).get(15, TimeUnit.SECONDS).isNotBlank())
            raw.shutdown()
            assertTrue(raw.awaitTermination(5, TimeUnit.SECONDS), "The actual traced worker must end")
            assertTrue(closed.await(5, TimeUnit.SECONDS), "Observe the actual listener retiring before explicit close")
            wrapped.shutdown()
            assertTrue(wrapped.awaitTermination(5, TimeUnit.SECONDS))
            val snapshot = wrapped.snapshot()
            assertTrue(snapshot.behavior.opens.contains("/etc/hostname"))
            assertTrue(snapshot.coverage.complete, "A retired producer must retain complete native evidence: ${snapshot.coverage.warnings}")
        } finally {
            raw.shutdownNow()
            assertTrue(raw.awaitTermination(5, TimeUnit.SECONDS))
            wrapped.shutdown()
            service.shutdown()
            runtime.daemonManager().stop()
        }
    }

    @Test
    fun `test profiler intercepts and logs file opens with path resolving and stack trace capture`() {
        val targetFile = File("/etc/hostname")
        assertTrue(targetFile.exists(), "/etc/hostname should exist on Linux")

        // Submit task inside the new stateless profile block
        val result =
            Profiler.profile {
                targetFile.readText()
            }

        assertTrue(result.value.isNotEmpty())
        val bob = result.behavior

        // Verify we captured the OPEN or OPENAT syscall in bob
        assertTrue(
            bob.syscalls.contains(Syscall.OPEN) ||
                bob.syscalls.contains(Syscall.OPENAT) ||
                bob.syscalls.contains(Syscall.OPENAT2),
            "Should capture file open syscall. Observed: ${bob.syscalls}",
        )
        assertTrue(bob.opens.contains("/etc/hostname"), "Should contain opened path /etc/hostname")
        assertTrue(result.coverage.complete, "A completed native file observation must drain: ${result.coverage.warnings}")

        // Assert that the stackProfile contains the syscall event and its stack trace has our test class name!
        assertTrue(bob.stackProfile.isNotEmpty(), "Stack profile should not be empty")
        val hasOurClass =
            bob.stackProfile.values.any { traces ->
                traces.any { frames ->
                    frames.any { frame -> frame.className.contains("ProfilerIntegrationTest") }
                }
            }
        assertTrue(hasOurClass, "Stack trace should contain the ProfilerIntegrationTest call frame")
    }

    @Test
    fun `test profiler robustly handles grandchild process execution without crashing`() {
        // Submit a task that runs a ProcessBuilder (triggers execve/execveat in grandchild)
        val result =
            Profiler.profile {
                val pb = ProcessBuilder("echo", "hello-profiler")
                val process = pb.start()
                val exitCode = process.waitFor()
                assertEquals(0, exitCode)
            }

        val bob = result.behavior
        assertTrue(
            bob.syscalls.contains(Syscall.EXECVE) || bob.syscalls.contains(Syscall.EXECVEAT),
            "Should capture process execution syscall. Observed: ${bob.syscalls}",
        )
    }

    @Test
    fun `test profiler end-to-end compilation creates a valid policy and dsl`() {
        val targetFile = File("/etc/hostname")
        assertTrue(targetFile.exists())

        // Read the file inside the sandboxed thread (triggers OPEN/OPENAT/OPENAT2)
        val result =
            Profiler.profile {
                targetFile.readText()
            }

        assertTrue(result.value.isNotEmpty())

        // Let's compile!
        val compiledPolicy = result.toPolicyAllowingIncomplete(
            ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build(),
        )
        val dsl =
            result
                .toDslAllowingIncomplete(
                    "ProcessPolicyBuilder.denyList().blockNetwork().blockProcessCreation().build()",
                    ProcessPolicyBuilder
                    .denyList()
                    .blockNetwork()
                    .blockProcessCreation()
                    .build(),
                )
        println("Profiler compiled DSL:\n$dsl")

        // The compiled policy should have the open variant unblocked!
        val arch = Arch.current()

        val openNr = Syscall.OPEN.numberFor(arch)
        val openatNr = Syscall.OPENAT.numberFor(arch)

        val openUnblocked = (openNr >= 0 && compiledPolicy.isSyscallAllowed(Syscall.OPEN)) || (openatNr >= 0 && compiledPolicy.isSyscallAllowed(Syscall.OPENAT))
        assertTrue(openUnblocked, "At least one of OPEN or OPENAT should be unblocked in compiled policy")

        // The compiled policy should allow reading from /etc/hostname
        assertTrue(
            compiledPolicy.allowedFsReadPaths.contains(
                io.mazewall.platform.lifecycle.SandboxedPath
                .of("/etc/hostname"),
            ),
            "Should contain read-path for /etc/hostname",
        )

        // Verify DSL has the correct builder and allowFsRead
        assertTrue(dsl.contains("WorkerPolicyBuilder.denyList()"))
        assertTrue(dsl.contains("allowFsRead(\"/etc/hostname\")"))
    }

    @Test
    fun `test profiler rejects being run inside virtual thread`() {
        val vExecutor = Executors.newVirtualThreadPerTaskExecutor()
        try {
            val future =
                vExecutor.submit {
                    Profiler.profile { println("inside virtual thread") }
                }
            val ex =
                org.junit.jupiter.api.assertThrows<java.util.concurrent.ExecutionException> {
                    future.get(5, TimeUnit.SECONDS)
                }
            assertTrue(ex.cause is IllegalStateException)
            assertTrue(ex.cause?.message?.contains("virtual thread") == true)
        } finally {
            vExecutor.shutdownNow()
        }
    }

    @Test
    fun `test profiler correctly resolves relative paths via AT_FDCWD`() {
        val fileName = "relative-test-${System.currentTimeMillis()}.txt"
        val file = File(fileName)
        file.writeText("relative content")
        try {
            val result =
                Profiler.profile {
                    // This triggers openat(AT_FDCWD, "filename", ...)
                    file.readText()
                }
            val absolutePath = file.absolutePath
            assertTrue(
                result.behavior.opens.contains(absolutePath),
                "Should resolve relative path $fileName to absolute path $absolutePath. Observed: ${result.behavior.opens}",
            )
        } finally {
            file.delete()
        }
    }

    @Test
    fun `test profiler correctly resolves fd based paths like FCHMOD`() {
        val file = File("fchmod-test-${System.currentTimeMillis()}.txt")
        file.writeText("content")
        val absolutePath = file.absolutePath
        val pool = Executors.newSingleThreadExecutor()
        val wrapped = Profiler.wrap(
            pool,
            false,
            ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build(),
        )
        try {
            wrapped
                .submit(
                    Callable {
                        java.lang.foreign.Arena.ofConfined().use { arena ->
                            val pathSeg = arena.allocateFrom(absolutePath)
                            val openRes =
                            LinuxNative.fileSystem.open(
                                ConfinedSegment(pathSeg),
                                io.mazewall.platform.lifecycle
                                .OpenFlags(0),
                            )

                            if (openRes is LinuxNative.SyscallResult.Success) {
                                val fd = openRes.getFdOrThrow("open profiler integration fixture")
                                val fchmodNr = Syscall.FCHMOD.numberFor(Arch.current()).toLong()
                                if (fchmodNr >= 0) {
LinuxNative.raw.syscall(
    fchmodNr,
    io.mazewall.platform.syscall.NativeArg
        .FdArg(fd),
    io.mazewall.platform.syscall.NativeArg
        .IntArg(0x1FF),
)
                                }
                                LinuxNative.fileSystem.close(fd)
                            }
                        }
                    },
                ).get(5, TimeUnit.SECONDS)

            awaitLogs(wrapped, 1)
            val eventsWithPath = wrapped.recentLogs.filter { it.paths.contains(absolutePath) }
            assertTrue(
                eventsWithPath.any { it.syscallName == "FCHMOD" || it.syscallName == "OPENAT" || it.syscallName == "OPEN" },
                "Should resolve fd-based syscall paths to absolute path $absolutePath. Observed events: ${
                    wrapped.recentLogs.map {
                        it.syscallName to it.paths
                    }
                }",
            )
        } finally {
            wrapped.shutdownNow()
            file.delete()
        }
    }

    @Test
    fun `test profiler daemon handles high-frequency concurrent events without stream corruption`() {
        val pool = Executors.newFixedThreadPool(8)
        val wrapped = Profiler.wrap(
            pool,
            false,
            ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build(),
        )
        try {
            val taskCount = 200
            val target = File("/etc/hostname")
            val futures =
                (1..taskCount).map {
                    wrapped.submit(
                        Callable {
                            target.readText()
                        },
                    )
                }
            futures.forEach { it.get(10, TimeUnit.SECONDS) }

            // If the stream was corrupted, BobCompiler would throw or return garbage.
            val bob = BobCompiler.compile(wrapped.recentLogs)
            assertTrue(bob.opens.contains("/etc/hostname"), "Should contain /etc/hostname")
            // We should have many events, but they should all be structurally valid.
            assertTrue(wrapped.recentLogs.isNotEmpty())

            // Validate that we don't have partial/corrupted events (e.g. empty syscall names)
            assertTrue(wrapped.recentLogs.all { it.syscallName.isNotEmpty() })
        } finally {
            wrapped.shutdownNow()
        }
    }

    @Test
    fun `test wrap() executor correctly resolves paths via daemon ptrace`() {
        val targetFile = File("/etc/hostname")
        val pool = Executors.newSingleThreadExecutor()
        val wrapped = Profiler.wrap(
            pool,
            false,
            ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build(),
        )
        try {
            val future =
                wrapped.submit(
                    Callable {
                        targetFile.readText()
                    },
                )
            future.get(5, TimeUnit.SECONDS)

            awaitLogs(wrapped, 1)
            val bob = wrapped.compileBillOfBehavior()
            assertTrue(
                bob.opens.contains("/etc/hostname"),
                "Path resolution should work in wrapped executor. Observed opens: ${bob.opens}",
            )
        } finally {
            wrapped.shutdownNow()
        }
    }

    @Test
    fun `test wrap() executor with multiple threads does not duplicate audit events`() {
        // We simulate multiple threads opening the same file.
        // Even if Landlock audit was enabled, the sharedPathCache should deduplicate them
        // if they happen within the 500ms window.
        val pool = Executors.newFixedThreadPool(4)
        val wrapped = Profiler.wrap(
            pool,
            false,
            ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build(),
        )
        try {
            val target = File("/etc/hostname")
            val tasks =
                (1..10).map {
                    wrapped.submit(
                        Callable {
                            target.readText()
                        },
                    )
                }
            tasks.forEach { it.get(30, TimeUnit.SECONDS) }

            awaitLogs(wrapped, 1)
            wrapped.shutdown()
            assertTrue(wrapped.awaitTermination(5, TimeUnit.SECONDS), "profiled tasks terminated")
            Profiler.shutdown() // Session close drains the listener before inspecting deduplication.
            wrapped.compileBillOfBehavior()
            // The number of OPEN/OPENAT events in recentLogs for /etc/hostname should be low
            // due to deduplication, even if triggered from different threads.
            val openEvents = wrapped.recentLogs.filter { it.paths.contains("/etc/hostname") }
            // Since they all run almost concurrently, most should be deduplicated.
            assertTrue(openEvents.size < 10, "Should have deduplicated some events. Observed: ${openEvents.size}")
        } finally {
            wrapped.shutdownNow()
        }
    }

    @Test
    fun `wrapped executor records running and queued tail work after shutdown`() {
        val pool = Executors.newSingleThreadExecutor()
        val wrapped = Profiler.wrap(
            pool,
            false,
            ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build(),
        )
        val running = CountDownLatch(1)
        val releaseWork = CountDownLatch(1)
        val tailFiles = listOf("running", "queued").map { name ->
            kotlin.io.path
                .createTempFile("profiler-$name-")
                .toFile()
                .apply { writeText(name) }
        }
        try {
            val first = wrapped.submit(
                Callable {
                    running.countDown()
                    releaseWork.awaitOrFail("profiled task released after shutdown")
                    tailFiles[0].readText()
                },
            )
            running.awaitOrFail("profiled task started before shutdown")
            val queued = wrapped.submit(Runnable { assertEquals("queued", tailFiles[1].readText()) }, "queued result")
            wrapped.shutdown()
            assertTrue(!wrapped.snapshot().coverage.complete)
            releaseWork.countDown()
            assertEquals("running", first.get(5, TimeUnit.SECONDS))
            assertEquals("queued result", queued.get(5, TimeUnit.SECONDS))
            assertTrue(wrapped.awaitTermination(5, TimeUnit.SECONDS))
            val result = wrapped.snapshot()
            assertTrue(result.coverage.complete, result.coverage.warnings.toString())
            for (file in tailFiles) {
                assertTrue(wrapped.recentLogs.any { file.absolutePath in it.paths }, "Missing tail observation for ${file.name}")
            }
        } finally {
            releaseWork.countDown()
            wrapped.shutdownNow()
            wrapped.awaitTermination(5, TimeUnit.SECONDS)
            tailFiles.forEach(File::delete)
        }
    }

    @Test
    fun `timed bulk executor admission captures a real operation`() {
        val input = kotlin.io.path
            .createTempFile("profiler-bulk-")
            .toFile()
            .apply { writeText("bulk work") }
        val wrapped = Profiler.wrap(
            Executors.newSingleThreadExecutor(),
            false,
            ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build(),
        )
        try {
            val tasks = listOf(Callable { input.readText() })
            assertEquals("bulk work", wrapped.invokeAll(tasks, 5, TimeUnit.SECONDS).single().get())
            wrapped.shutdown()
            assertTrue(wrapped.awaitTermination(5, TimeUnit.SECONDS))
            assertTrue(wrapped.snapshot().coverage.complete)
            assertTrue(wrapped.recentLogs.any { input.absolutePath in it.paths })
        } finally {
            wrapped.shutdownNow()
            wrapped.awaitTermination(5, TimeUnit.SECONDS)
            input.delete()
        }
    }

    @Test
    fun `test wrap() executor captures stack traces correctly`() {
        val targetFile = File("/etc/hostname")
        val pool = Executors.newSingleThreadExecutor()
        val wrapped = Profiler.wrap(
            pool,
            ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build(),
        )
        try {
            wrapped
                .submit(
                    Callable {
                        targetFile.readText()
                    },
                ).get(5, TimeUnit.SECONDS)

            awaitStackProfiles(wrapped, 1)
            assertTrue(
                wrapped.recentStackProfiles.isNotEmpty(),
                "Stack profiles should be captured in wrapped executor",
            )
            val hasOurClass =
                wrapped.recentStackProfiles.values.any { traces ->
                    traces.any { frames ->
                        frames.any { frame -> frame.className.contains("ProfilerIntegrationTest") }
                    }
                }
            assertTrue(hasOurClass, "Stack trace in wrapped executor should contain ProfilerIntegrationTest")
        } finally {
            wrapped.shutdownNow()
        }
    }

    @Test
    fun `test profiler captures untracked background thread syscalls with sentinel stack trace`() {
        io.mazewall.enforcer.api.IsolatedProcessTester
            .runIsolatedMethod(javaClass.name, "untrackedDescendantBody")
    }

    fun untrackedDescendantBody() {
        val targetFile = File("/etc/hostname")
        assertTrue(targetFile.exists())

        val result = Profiler.profile(processWide = true, captureStackTraces = true) {
            val read = java.util.concurrent.CompletableFuture<String>()
            val thread = Thread {
                try {
                    read.complete(targetFile.readText())
                } catch (failure: Throwable) {
                    read.completeExceptionally(failure)
                }
            }
            thread.start()
            try {
                assertTrue(read.get(5, TimeUnit.SECONDS).isNotBlank(), "Actual descendant I/O must succeed")
            } finally {
                thread.join(5_000)
                kotlin.test.assertFalse(thread.isAlive, "The actual descendant must physically retire")
            }
        }

        val bob = result.behavior
        assertTrue(bob.opens.contains("/etc/hostname"))
        assertTrue(bob.stackProfile.isNotEmpty())

        val hasSentinel = bob.stackProfile.values.any { traces ->
            traces.any { frames ->
                frames.any { frame -> frame.className.contains("<untracked_descendant_thread>") }
            }
        }
        assertTrue(hasSentinel, "Should contain untracked descendant thread sentinel in stack profile")
    }
}
