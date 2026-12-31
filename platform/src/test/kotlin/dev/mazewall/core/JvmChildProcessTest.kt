package dev.mazewall.platform.lifecycle

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Path
import java.nio.file.attribute.FileAttribute
import java.util.concurrent.atomic.AtomicInteger

class JvmChildProcessTest {
    @Test
    fun `commandLine includes java, heap, classpath, main, and args`() {
        val spec =
            JvmChildSpec(
                mainClass = "dev.mazewall.ExampleMain",
                mainArgs = listOf("/tmp/sock"),
                maxHeap = "32m",
                extraJvmArgs = listOf("-Dfoo=bar"),
                javaAgents = JavaAgentSelection.None,
            )
        val cmd = JvmChildProcess.commandLine(spec)
        assertEquals(System.getProperty("java.home") + "/bin/java", cmd[0])
        assertTrue(cmd.contains("--enable-native-access=ALL-UNNAMED"))
        assertTrue(cmd.contains("-Xmx32m"))
        assertTrue(cmd.contains("-XX:-EnableJVMCI"))
        assertTrue(cmd.contains("-XX:-UseJVMCICompiler"))
        // Unlock must precede the flags it unlocks (experimental-option validation).
        assertTrue(cmd.indexOf("-XX:+UnlockExperimentalVMOptions") in 0 until cmd.indexOf("-XX:-EnableJVMCI"))
        assertTrue(cmd.contains("-Dfoo=bar"))
        val cpIndex = cmd.indexOf("-cp")
        assertTrue(cpIndex >= 0)
        assertEquals("dev.mazewall.ExampleMain", cmd[cpIndex + 2])
        assertEquals("/tmp/sock", cmd.last())
        assertFalse(cmd.any { it.startsWith("-javaagent:") })
        assertEquals(System.getProperty("java.class.path"), cmd[cpIndex + 1])
    }

    @Test
    fun `commandLine uses curated classpath when provided`() {
        val spec =
            JvmChildSpec(
                mainClass = "dev.mazewall.ExampleMain",
                javaAgents = JavaAgentSelection.None,
                classpath = "/tmp/portal-worker.jar:/tmp/portal.jar",
            )
        val cmd = JvmChildProcess.commandLine(spec)
        val cpIndex = cmd.indexOf("-cp")
        assertEquals("/tmp/portal-worker.jar:/tmp/portal.jar", cmd[cpIndex + 1])
        assertFalse(cmd[cpIndex + 1] == System.getProperty("java.class.path"))
    }

    @Test
    fun `commandLine uses module-path and hardened native flags when mainModule is set`() {
        val spec =
            JvmChildSpec(
                mainClass = "dev.mazewall.enforcer.internal.supervisor.SupervisorDaemon",
                mainArgs = listOf("/tmp/sock", "--confined-read-v1"),
                javaAgents = JavaAgentSelection.None,
                modulePath = listOf(Path.of("/opt/platform.jar"), Path.of("/opt/enforcer.jar")),
                nativeAccessModules = listOf("dev.mazewall.platform"),
                mainModule = "dev.mazewall.enforcer",
            )
        val cmd = JvmChildProcess.commandLine(spec)
        assertTrue(cmd.contains("--enable-native-access=dev.mazewall.platform"))
        assertTrue(cmd.contains("--illegal-native-access=deny"))
        assertTrue(cmd.contains("--sun-misc-unsafe-memory-access=deny"))
        assertFalse(cmd.contains("--enable-native-access=ALL-UNNAMED"))
        assertTrue(cmd.contains("--module-path=/opt/platform.jar:/opt/enforcer.jar"))
        assertFalse(cmd.contains("-cp"))
        val mIndex = cmd.indexOf("-m")
        assertTrue(mIndex >= 0)
        assertEquals("dev.mazewall.enforcer/dev.mazewall.enforcer.internal.supervisor.SupervisorDaemon", cmd[mIndex + 1])
        assertEquals(listOf("/tmp/sock", "--confined-read-v1"), cmd.subList(mIndex + 2, cmd.size))
    }

    @Test
    fun `commandLine uses modulePath and scoped native access without ALL-UNNAMED or classpath`() {
        val spec =
            JvmChildSpec(
                mainClass = "dev.mazewall.portal.worker.PortalWorkerMain",
                mainModule = "dev.mazewall.portal.worker",
                modulePath = listOf(Path.of("/opt/platform.jar"), Path.of("/opt/worker.jar")),
                nativeAccessModules = listOf("dev.mazewall.platform", "dev.mazewall.enforcer"),
                javaAgents = JavaAgentSelection.None,
            )
        val cmd = JvmChildProcess.commandLine(spec)
        assertTrue(cmd.contains("--enable-native-access=dev.mazewall.platform,dev.mazewall.enforcer"))
        assertTrue(cmd.contains("--illegal-native-access=deny"))
        assertFalse(cmd.any { it.contains("ALL-UNNAMED") })
        assertFalse(cmd.contains("-cp"))
        val mpIndex = cmd.indexOf("--module-path")
        assertTrue(mpIndex >= 0)
        assertEquals("/opt/platform.jar:/opt/worker.jar", cmd[mpIndex + 1])
        val mIndex = cmd.indexOf("-m")
        assertTrue(mIndex >= 0)
        assertEquals("dev.mazewall.portal.worker/dev.mazewall.portal.worker.PortalWorkerMain", cmd[mIndex + 1])

        assertThrows(IllegalArgumentException::class.java) {
            JvmChildProcess.commandLine(spec.copy(classpath = "/opt/legacy.jar"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            JvmChildProcess.commandLine(JvmChildSpec("pkg.Main", mainModule = "pkg.mod"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            JvmChildProcess.commandLine(spec.copy(enableNativeAccess = false))
        }
    }

    @Test
    fun `stripInheritedJvmOptions removes Graal Gradle injectors only`() {
        val env =
            mutableMapOf(
                "JAVA_TOOL_OPTIONS" to "-XX:+EnableJVMCIProduct",
                "_JAVA_OPTIONS" to "-Xmx8m",
                "JDK_JAVA_OPTIONS" to "--enable-native-access=ALL-UNNAMED",
                "PATH" to "/usr/bin",
            )
        JvmChildProcess.stripInheritedJvmOptions(env)
        assertFalse(env.containsKey("JAVA_TOOL_OPTIONS"))
        assertFalse(env.containsKey("_JAVA_OPTIONS"))
        assertFalse(env.containsKey("JDK_JAVA_OPTIONS"))
        assertEquals("/usr/bin", env["PATH"])
    }

    @Test
    fun `start delegates to ProcessLauncher`() {
        val seen = mutableListOf<List<String>>()
        val launcher =
            object : ProcessLauncher {
                override fun startProcess(
                    args: List<String>,
                    redirectErrorStream: Boolean,
                ): Process {
                    seen.add(args)
                    return DummyProcess()
                }

                override fun addShutdownHook(hook: Thread) = Unit

                override fun removeShutdownHook(hook: Thread) = Unit

                override fun createTempDirectory(
                    prefix: String,
                    vararg attrs: FileAttribute<*>,
                ): Path = Path.of("/tmp/x")

                override fun createTempDirectory(
                    dir: Path,
                    prefix: String,
                    vararg attrs: FileAttribute<*>,
                ): Path = dir.resolve("x")

                override fun deleteIfExists(path: Path): Boolean = true

                override fun exists(path: Path): Boolean = true
            }
        val proc =
            JvmChildProcess.start(
                launcher,
                JvmChildSpec("com.example.Main", javaAgents = JavaAgentSelection.None),
            )
        assertEquals(1, seen.size)
        assertTrue(seen[0].contains("com.example.Main"))
        assertEquals(0, proc.waitFor())
    }

    @Test
    fun `stdout pump counts down on sentinel`() {
        val process = DummyProcess(stdout = "noise\nREADY_OK\nmore\n")
        val lines = mutableListOf<String>()
        val pump =
            JvmChildProcess.startStdoutPump(
                process,
                readySentinel = "READY_OK",
                onLine = { lines.add(it) },
                threadName = "test-child-stdout",
            )
        assertTrue(JvmChildProcess.awaitReady(pump, 5))
        pump.thread.join(5_000)
        assertTrue(lines.contains("READY_OK"))
    }

    @Test
    fun `stdout pump ignores line that only contains readiness sentinel`() {
        val process = DummyProcess(stdout = "not MAZEWALL_DAEMON_READY yet\n")
        val lines = mutableListOf<String>()
        val pump =
            JvmChildProcess.startStdoutPump(
                process,
                readySentinel = "MAZEWALL_DAEMON_READY",
                onLine = { lines.add(it) },
                threadName = "test-child-stdout-substring",
            )
        assertFalse(JvmChildProcess.awaitReady(pump, 5))
        pump.thread.join(5_000)
        assertEquals(listOf("not MAZEWALL_DAEMON_READY yet"), lines)
    }

    @Test
    fun `bounded stdout pump discards oversized lines and keeps reading`() {
        val process = DummyProcess(stdout = "READY_OK${"x".repeat(16_384)}\r\n0123456789\rlast")
        val lines = mutableListOf<String>()
        var omitted = 0
        val pump =
            JvmChildProcess.startBoundedStdoutPump(
                process,
                readySentinel = "READY_OK",
                maxLineChars = 10,
                onLine = { lines.add(it) },
                onOversizedLine = { omitted++ },
                threadName = "test-bounded-child-stdout",
                onStreamClosed = {},
            )
        assertFalse(JvmChildProcess.awaitReady(pump, 5))
        pump.thread.join(5_000)
        assertFalse(pump.thread.isAlive)
        assertEquals(listOf("0123456789", "last"), lines)
        assertEquals(1, omitted)
    }

    @Test
    fun `JacocoOnly keeps only jacoco agents from this JVM`() {
        val selected = JvmChildProcess.selectedJavaAgents(JavaAgentSelection.JacocoOnly)
        assertTrue(selected.all { it.startsWith("-javaagent:") && it.contains("jacoco") })
        val none = JvmChildProcess.selectedJavaAgents(JavaAgentSelection.None)
        assertTrue(none.isEmpty())
    }

    @Test
    fun `unix endpoint falls back to tmp when sun_path is too long`() {
        val calls = AtomicInteger()
        val launcher =
            object : ProcessLauncher {
                override fun startProcess(
                    args: List<String>,
                    redirectErrorStream: Boolean,
                ) = DummyProcess()

                override fun addShutdownHook(hook: Thread) = Unit

                override fun removeShutdownHook(hook: Thread) = Unit

                override fun createTempDirectory(
                    prefix: String,
                    vararg attrs: FileAttribute<*>,
                ): Path {
                    calls.incrementAndGet()
                    return Path.of("/" + "n".repeat(200), "dir")
                }

                override fun createTempDirectory(
                    dir: Path,
                    prefix: String,
                    vararg attrs: FileAttribute<*>,
                ): Path {
                    calls.incrementAndGet()
                    return dir.resolve("short")
                }

                override fun deleteIfExists(path: Path): Boolean = true

                override fun exists(path: Path): Boolean = true
            }
        val endpoint = PrivateUnixEndpoint.create(launcher, "mazewall-test-", "ipc.sock")
        assertTrue(PrivateUnixEndpoint.utf8Length(endpoint.path) <= PrivateUnixEndpoint.MAX_SUN_PATH_BYTES)
        assertEquals(Path.of("/tmp/short"), endpoint.dir)
        assertTrue(calls.get() >= 2)
    }

    private class DummyProcess(
        stdout: String = "",
    ) : Process() {
        private val input = stdout.byteInputStream()

        override fun getOutputStream() = java.io.ByteArrayOutputStream()

        override fun getInputStream() = input

        override fun getErrorStream() = java.io.ByteArrayInputStream(byteArrayOf())

        override fun waitFor(): Int = 0

        override fun exitValue(): Int = 0

        override fun destroy() = Unit
    }
}
