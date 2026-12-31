package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.process.JavaAgentSelection
import dev.mazewall.platform.process.JvmChildProcess
import dev.mazewall.platform.process.JvmChildSpec
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit

class SocketHelperOwnerDeathTest {
    @Test
    fun `helper refuses a missing original parent before opening IPC`() {
        val command = JvmChildProcess.commandLine(
            JvmChildSpec(SocketHelperMain::class.java.name, listOf(SocketHelperMain.FD3_ARG, "0"), javaAgents = JavaAgentSelection.None),
        )
        val helper = ProcessBuilder(command)
            .redirectInput(Path.of("/dev/null").toFile())
            .redirectError(ProcessBuilder.Redirect.INHERIT)
            .start()
        try {
            assertTrue(helper.waitFor(10, TimeUnit.SECONDS))
            assertEquals(125, helper.exitValue())
        } finally {
            helper.destroyForcibly()
            helper.waitFor(5, TimeUnit.SECONDS)
            TestProcessLauncher.closeStreams(helper)
        }
    }

    @Test
    fun `killing owner exits helper blocked in accept and releases imported listener`() {
        val command = JvmChildProcess.commandLine(JvmChildSpec(SocketHelperOwnerFixture::class.java.name, javaAgents = JavaAgentSelection.None))
        val owner = ProcessBuilder(command)
            .redirectInput(Path.of("/dev/null").toFile())
            .redirectError(ProcessBuilder.Redirect.INHERIT)
            .start()
        var helper: ProcessHandle? = null
        try {
            val identity = java.util.concurrent.CompletableFuture
                .supplyAsync { owner.inputReader().readLine() }
                .get(10, TimeUnit.SECONDS)
                .split(" ")
            helper = ProcessHandle.of(identity[0].toLong()).orElseThrow()
            val helperPath = Path.of("/proc", helper.pid().toString())
            val inode = identity[1]
            val socketInode = inode.removePrefix("socket:[").removeSuffix("]")
            await("helper hides /proc/<pid>/fd under PR_SET_DUMPABLE=0") {
                try {
                    Files.list(helperPath.resolve("fd")).use { it.count() }
                    false
                } catch (_: java.nio.file.AccessDeniedException) {
                    true
                } catch (_: java.nio.file.NoSuchFileException) {
                    false
                }
            }
            await("imported listener visible in /proc/net/tcp") {
                Files.readAllLines(Path.of("/proc/net/tcp")).any { it.trim().split(Regex("\\s+")).contains(socketInode) }
            }
            await("helper redacts wchan under PR_SET_DUMPABLE=0") {
                if (!Files.exists(helperPath.resolve("task"))) {
                    false
                } else {
                    try {
                        Files.list(helperPath.resolve("task")).use { paths ->
                            paths.allMatch { taskDir ->
                                try {
                                    Files.readString(taskDir.resolve("wchan")).trim() == "0"
                                } catch (_: java.nio.file.NoSuchFileException) {
                                    true
                                }
                            }
                        }
                    } catch (_: java.nio.file.NoSuchFileException) {
                        false
                    }
                }
            }
            owner.destroyForcibly()
            assertTrue(owner.waitFor(5, TimeUnit.SECONDS))
            await("helper exited independently of blocked accept") { procExited(helperPath) }
            await("imported listener released") { Files.readAllLines(Path.of("/proc/net/tcp")).none { it.trim().split(Regex("\\s+")).contains(socketInode) } }
        } finally {
            owner.destroyForcibly()
            owner.waitFor(5, TimeUnit.SECONDS)
            TestProcessLauncher.closeStreams(owner)
            helper?.destroyForcibly()
        }
    }

    private fun await(
        description: String,
        condition: () -> Boolean,
    ) {
        dev.mazewall.testing.awaitCondition(java.time.Duration.ofSeconds(8), description, condition)
    }

    @Test
    fun `confirmed proc disappearance is exit and unrelated read failures propagate`() {
        assertTrue(procExited(Path.of("/proc/mazewall-missing-helper")))
        val directory = Files.createTempDirectory("owner-death-stat")
        try {
            Files.writeString(directory.resolve("stat"), "1 (helper) S")
            assertFalse(procExited(directory))
            Files.writeString(directory.resolve("stat"), "1 (helper) Z")
            assertTrue(procExited(directory))
            Files.delete(directory.resolve("stat"))
            Files.createDirectory(directory.resolve("stat"))
            assertThrows(java.io.IOException::class.java) { procExited(directory) }
        } finally {
            directory.toFile().deleteRecursively()
        }
    }
}

internal fun procExited(path: Path): Boolean =
    try {
        !Files.exists(path) || Files.readString(path.resolve("stat")).substringAfterLast(") ").startsWith("Z")
    } catch (gone: java.nio.file.NoSuchFileException) {
        true
    } catch (failure: java.io.IOException) {
        if (failure.message?.contains("No such process") != true) throw failure
        true
    }

/** Fresh owner JVM intentionally killed while its child holds a blocked accept. */
object SocketHelperOwnerFixture {
    @JvmStatic
    fun main(args: Array<String>) {
        SocketHelperProcess.start().retireAfter { helper ->
            val listener = (SupervisorDescriptorResult.from(LinuxNative.networking.socket(2, 1 or 524288, 0), LinuxNative) as SupervisorDescriptorResult.Opened).descriptor
            listener.retireAfter {
                NativeArena.ofConfined().use { arena ->
                    val address = arena.allocate(16)
                    ManagedSegment.copy(byteArrayOf(2, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0), 0, address, 0, 16)
                    check(LinuxNative.networking.bind(listener.handle, address, 16) is LinuxNative.SyscallResult.Success)
                    check(LinuxNative.networking.listen(listener.handle, 1) is LinuxNative.SyscallResult.Success)
                }
                val pid = ProcessHandle
                    .current()
                    .children()
                    .findFirst()
                    .orElseThrow()
                    .pid()
                val inode = Files.readSymbolicLink(Path.of("/proc/self/fd", listener.handle.value.toString()))
                println("$pid $inode")
                helper.execute(SocketOperation.Accept(0), listener)
            }
        }
    }
}
