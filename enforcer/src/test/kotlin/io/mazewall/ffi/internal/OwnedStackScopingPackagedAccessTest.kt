package io.mazewall.ffi.internal

import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockProcess
import io.mazewall.enforcer.api.MockProcessLauncher
import io.mazewall.enforcer.api.MockSocketManager
import io.mazewall.enforcer.internal.supervisor.SupervisorDaemon
import io.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class OwnedStackScopingPackagedAccessTest {
    @Test
    fun `shutdown hook illegal state is swallowed while assertion error gate timeout propagates`() {
        val swallowedProcess = MockProcess(555, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val swallowedLauncher = object : MockProcessLauncher(swallowedProcess) {
            override fun removeShutdownHook(hook: Thread) {
                super.removeShutdownHook(hook)
                throw IllegalStateException("simulated check timeout")
            }
        }
        val swallowedManager = SupervisorDaemonManager(MockNativeEngine(), MockSocketManager(), swallowedLauncher, onUnexpectedExit = {})
        val swallowedContext = swallowedManager.getOrSpawnSharedDaemon()
        swallowedManager.stop()
        assertFalse(swallowedContext.daemonProcess.isAlive)

        val secondaryCleanup = IllegalStateException("secondary destroy failure")
        val gatedProcess = object : MockProcess(556, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n") {
            override fun destroyForcibly(): Process {
                setAlive(false)
                throw secondaryCleanup
            }
        }
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val stops = AtomicInteger()
        val gateFailure = AtomicReference<Throwable?>()
        val gatedLauncher = object : MockProcessLauncher(gatedProcess) {
            override fun removeShutdownHook(hook: Thread) {
                if (stops.incrementAndGet() == 1) {
                    entered.countDown()
                    if (!release.await(20, TimeUnit.MILLISECONDS)) {
                        val failure = AssertionError("history helper stop release timed out")
                        gateFailure.compareAndSet(null, failure)
                        throw failure
                    }
                }
                super.removeShutdownHook(hook)
            }
        }
        val manager = SupervisorDaemonManager(MockNativeEngine(), MockSocketManager(), gatedLauncher, onUnexpectedExit = {})
        manager.getOrSpawnSharedDaemon()
        val stopperFailure = AtomicReference<Throwable?>()
        val stopThread = Thread.ofPlatform().unstarted {
            try {
                manager.stop()
            } catch (failure: Throwable) {
                stopperFailure.set(failure)
            }
        }
        try {
            stopThread.start()
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            stopThread.join(5000)
            assertFalse(stopThread.isAlive)
        } finally {
            release.countDown()
            stopThread.join(5000)
        }
        val expected = requireNotNull(gateFailure.get())
        assertTrue(expected is AssertionError)
        assertSame(expected, stopperFailure.get())
        assertTrue(expected.suppressed.contains(secondaryCleanup))
        assertEquals(1, stops.get())
    }

    @Test
    fun `helper fixture arguments require exact canonical inputs`() {
        val directory = Files.createTempDirectory("helper-arguments").toRealPath()
        val manifest = Files.createFile(directory.resolve("support.tsv"))
        try {
            for (mode in listOf("protected-canonical-helper", "t4-history-helper")) {
                val parsed = OwnedStackScopingPackagedBridge.parseHelperArguments(arrayOf(mode, manifest.toString(), directory.toString()))
                assertEquals(manifest, parsed.manifest)
                assertEquals(directory, parsed.applicationRoot)
                assertThrows<IllegalArgumentException> { OwnedStackScopingPackagedBridge.parseHelperArguments(arrayOf(mode)) }
                assertThrows<IllegalArgumentException> { OwnedStackScopingPackagedBridge.parseHelperArguments(arrayOf(mode, manifest.toString(), directory.toString(), "extra")) }
                assertThrows<IllegalArgumentException> { OwnedStackScopingPackagedBridge.parseHelperArguments(arrayOf(mode, "relative", directory.toString())) }
                assertThrows<IllegalArgumentException> { OwnedStackScopingPackagedBridge.parseHelperArguments(arrayOf(mode, directory.resolve("missing").toString(), directory.toString())) }
                assertThrows<IllegalArgumentException> { OwnedStackScopingPackagedBridge.parseHelperArguments(arrayOf(mode, manifest.toString(), manifest.toString())) }
                assertThrows<IllegalArgumentException> { OwnedStackScopingPackagedBridge.run(arrayOf(mode)) }
            }
            assertThrows<IllegalArgumentException> {
                OwnedStackScopingPackagedBridge.parseHelperArguments(arrayOf("unknown-helper-mode", manifest.toString(), directory.toString()))
            }
        } finally {
            Files.delete(manifest)
            Files.delete(directory)
        }
    }

    @Test
    fun `helper support manifest rejects malformed and duplicate entries`() {
        val path = Files.createTempFile("helper-support", ".jar").toRealPath()
        try {
            val digest = "a".repeat(64)
            val entry = "$digest\t$path"
            assertEquals(1, OwnedStackScopingPackagedBridge.parseHelperSupport(listOf(entry)).size)
            assertThrows<IllegalArgumentException> { OwnedStackScopingPackagedBridge.parseHelperSupport(emptyList()) }
            assertThrows<IllegalArgumentException> { OwnedStackScopingPackagedBridge.parseHelperSupport(listOf("bad\t$path")) }
            assertThrows<IllegalArgumentException> { OwnedStackScopingPackagedBridge.parseHelperSupport(listOf(entry, entry)) }
            assertThrows<IllegalArgumentException> { OwnedStackScopingPackagedBridge.parseHelperSupport(listOf("$digest\trelative.jar")) }
        } finally {
            Files.delete(path)
        }
    }

    @Test
    fun `helper support manifest rejects a missing exact file`() {
        val directory = Files.createTempDirectory("missing-helper-support")
        try {
            val missing = directory.resolve("absent.jar").toAbsolutePath().normalize()
            assertThrows<IllegalArgumentException> {
                OwnedStackScopingPackagedBridge.parseHelperSupport(listOf("${"a".repeat(64)}\t$missing"))
            }
        } finally {
            Files.delete(directory)
        }
    }

    @Test
    fun `actual final jar child accepts the seven role component baseline`() {
        val classpath = requireNotNull(System.getProperty("mazewall.managed.fixture.classpath")).split(java.io.File.pathSeparator)
        assertEquals(5, classpath.size)
        val definitions = assertUniqueEffectiveDefinitions(classpath)
        val output = runChild(classpath, "valid")
        assertTrue(output.contains("MANAGED_COMPONENT_VALID"))
        auditLoadedDefinitions(output, definitions)
        val report = java.nio.file.Path
            .of("build", "reports", "managed-layout", "class-loads.log")
        java.nio.file.Files
            .createDirectories(report.parent)
        java.nio.file.Files
            .writeString(report, output)
    }

    @Test
    fun `paired helper enforcer role and launch swaps reach and reject wrong code source`() {
        val classpath = requireNotNull(System.getProperty("mazewall.managed.fixture.classpath")).split(java.io.File.pathSeparator).toMutableList()
        java.util.Collections.swap(classpath, 0, 1)
        assertTrue(runChild(classpath, "reject").contains("MANAGED_REJECTED:live deployment: managed witness origin"))
    }

    @Test
    fun `same file in two managed roles is rejected before witness lookup`() {
        val classpath = requireNotNull(System.getProperty("mazewall.managed.fixture.classpath")).split(java.io.File.pathSeparator).toMutableList()
        classpath[1] = classpath[0]
        assertTrue(runChild(classpath, "reject").contains("MANAGED_REJECTED:live deployment: managed file alias"))
    }

    @Test
    fun `alternate system loader rejects mismatched defining loader`() {
        val classpath = requireNotNull(System.getProperty("mazewall.managed.fixture.classpath")).split(java.io.File.pathSeparator)
        assertTrue(runChild(classpath, "reject", true).contains("MANAGED_REJECTED:live deployment: managed witness origin"))
    }

    @Test
    fun `missing extra duplicate and one-sided reorder reach structural rejection`() {
        val classpath = requireNotNull(System.getProperty("mazewall.managed.fixture.classpath")).split(java.io.File.pathSeparator)
        for (mode in listOf("missing", "extra", "duplicate")) {
            assertTrue(runChild(classpath, mode).contains("MANAGED_REJECTED:live deployment: managed role set"), mode)
        }
        assertTrue(runChild(classpath, "one-sided").contains("MANAGED_REJECTED:live deployment: managed classpath order"))
    }

    @Test
    fun `extra actual classpath entry is rejected before file and witness checks`() {
        val classpath = requireNotNull(System.getProperty("mazewall.managed.fixture.classpath")).split(java.io.File.pathSeparator)
        assertTrue(runChild(classpath + classpath.first(), "extra-actual").contains("MANAGED_REJECTED:live deployment: actual managed classpath"))
    }

    @Test
    fun `component rejects mismatched repo source`() {
        val classpath = requireNotNull(System.getProperty("mazewall.managed.fixture.classpath")).split(java.io.File.pathSeparator)
        assertTrue(runChild(classpath, "repo-source").contains("MANAGED_REJECTED:live deployment: managed source association"))
    }

    @Test
    fun `component rejects empty external evidence`() {
        val classpath = requireNotNull(System.getProperty("mazewall.managed.fixture.classpath")).split(java.io.File.pathSeparator)
        assertTrue(runChild(classpath, "external-source").contains("MANAGED_REJECTED:live deployment: managed external evidence"))
    }

    @Test
    fun `component digest mismatch and production missing authority refuse at their own checks`() {
        val classpath = requireNotNull(System.getProperty("mazewall.managed.fixture.classpath")).split(java.io.File.pathSeparator)
        assertTrue(runChild(classpath, "bad-digest").contains("MANAGED_REJECTED:live deployment: managed test digest"))
        assertTrue(runChild(classpath, "production").contains("MANAGED_REJECTED:live deployment: managed expectations unavailable"))
    }

    @Test
    fun `duplicate effective test fixture class is rejected by test owned archive inventory`() {
        val classpath = requireNotNull(System.getProperty("mazewall.managed.fixture.classpath")).split(java.io.File.pathSeparator).toMutableList()
        val member = "io/mazewall/ffi/internal/OwnedStackScopingPackagedWorkload.class"
        val bytes = java.util.jar
            .JarFile(classpath[4])
            .use { jar -> jar.getInputStream(jar.getJarEntry(member)).readAllBytes() }
        val jar = java.nio.file.Files
            .createTempFile(
                java.nio.file.Path
                .of("build"),
                    "managed-duplicate-",
                ".jar",
            )
        java.util.jar
            .JarOutputStream(
            java.nio.file.Files
            .newOutputStream(jar),
        ).use { output ->
            output.putNextEntry(java.util.jar.JarEntry(member))
            output.write(bytes)
            output.closeEntry()
        }
        classpath[3] = jar.toRealPath().toString()
        val failure = org.junit.jupiter.api
            .assertThrows<IllegalStateException> { assertUniqueEffectiveDefinitions(classpath) }
        assertTrue(failure.message.orEmpty().contains(member))
    }

    @Test
    fun `packaged main producer links and refuses unavailable native bootstrap`() {
        val classpath = requireNotNull(System.getProperty("mazewall.managed.fixture.classpath")).split(java.io.File.pathSeparator)
        val output = runChild(classpath, "producer")
        println(output)
        assertTrue(output.contains("MANAGED_PRODUCER_UNSUPPORTED reason=MissingBinding"), output)
        assertTrue(output.contains("MANAGED_PRODUCER_DRAIN_COMPLETE"), output)
    }

    @Test
    fun `unreviewed service entry is rejected by test owned archive inventory`() {
        val classpath = requireNotNull(System.getProperty("mazewall.managed.fixture.classpath")).split(java.io.File.pathSeparator).toMutableList()
        val jar = java.nio.file.Files
            .createTempFile(
                java.nio.file.Path
                .of("build"),
                    "managed-service-",
                ".jar",
            )
        java.util.jar
            .JarOutputStream(
            java.nio.file.Files
            .newOutputStream(jar),
        ).use { output ->
            output.putNextEntry(java.util.jar.JarEntry("META-INF/services/example.Unreviewed"))
            output.write("unreviewed.Provider\n".toByteArray())
            output.closeEntry()
        }
        classpath[3] = jar.toRealPath().toString()
        val failure = org.junit.jupiter.api
            .assertThrows<IllegalStateException> { assertUniqueEffectiveDefinitions(classpath) }
        assertTrue(failure.message.orEmpty().contains("unexpected service"))
    }

    @Test
    fun `manifest classpath expansion is rejected before witness lookup`() {
        val classpath = requireNotNull(System.getProperty("mazewall.managed.fixture.classpath")).split(java.io.File.pathSeparator).toMutableList()
        val manifest = java.util.jar.Manifest().apply {
            mainAttributes[java.util.jar.Attributes.Name.MANIFEST_VERSION] = "1.0"
            mainAttributes[java.util.jar.Attributes.Name.CLASS_PATH] = "unreviewed.jar"
        }
        val jar = java.nio.file.Files
            .createTempFile(
                java.nio.file.Path
                .of("build"),
                    "managed-manifest-",
                ".jar",
            )
        java.util.jar
            .JarOutputStream(
                java.nio.file.Files
                .newOutputStream(jar),
                    manifest,
            ).use { }
        classpath[3] = jar.toRealPath().toString()
        assertTrue(runChild(classpath, "reject").contains("MANAGED_REJECTED:live deployment: managed manifest classpath"))
    }

    private fun assertUniqueEffectiveDefinitions(classpath: List<String>): Map<String, String> {
        val owners = mutableMapOf<String, String>()
        classpath.forEach { entry ->
            val path = java.nio.file.Path
                .of(entry)
                .toRealPath()
            val digest = java.util.HexFormat
                .of()
                .formatHex(
                    java.security.MessageDigest
                    .getInstance("SHA-256")
                    .digest(
                        java.nio.file.Files
                        .readAllBytes(path),
                    ),
                )
            println("MANAGED_ARCHIVE $path sha256=$digest")
            java.util.jar.JarFile(path.toFile(), false, java.util.zip.ZipFile.OPEN_READ, Runtime.version()).use { jar ->
                val attributes = jar.manifest?.mainAttributes
                for (name in listOf("Premain-Class", "Agent-Class", "Launcher-Agent-Class")) {
                    check(attributes?.getValue(name) == null) { "unexpected agent manifest in $path: $name" }
                }
                val services = jar
                    .entries()
                    .asSequence()
                    .filter { !it.isDirectory && it.name.startsWith("META-INF/services/") }
                    .toList()
                check(services.isEmpty()) { "unexpected service in $path: ${services.map { it.name }}" }
                jar.versionedStream().filter { !it.isDirectory && it.name.endsWith(".class") && it.name != "module-info.class" }.forEach { member ->
                    val previous = owners.putIfAbsent(member.name, path.toString())
                    check(previous == null) { "Duplicate effective class ${member.name}: $previous and $path" }
                }
            }
        }
        return owners
    }

    private fun auditLoadedDefinitions(
        output: String,
        definitions: Map<String, String>,
    ) {
        val pattern = Regex("""\[class,load] ([^ ]+) source: (file:[^ ]+)""")
        var checked = 0
        output.lineSequence().forEach { line ->
            val match = pattern.find(line) ?: return@forEach
            val className = match.groupValues[1]
            val source = java.nio.file.Path
                .of(java.net.URI(match.groupValues[2]))
                .toRealPath()
                .toString()
            val entry = className.replace('.', '/') + ".class"
            assertEquals(source, definitions[entry], "loaded class does not match effective archive entry: $className")
            checked++
        }
        assertTrue(checked > 0, "no file-sourced classes observed")
        println("MANAGED_LOADED_CLASS_AUDIT count=$checked")
    }

    private fun runChild(
        classpath: List<String>,
        mode: String,
        alternateLoader: Boolean = false,
        expectedOverride: String? = null,
        argumentsOverride: String? = null,
        childArgs: List<String> = emptyList(),
    ): String {
        val command = buildChildCommand(classpath, mode, alternateLoader, expectedOverride, argumentsOverride, childArgs)
        val child = ProcessBuilder(command).redirectErrorStream(true).start()
        val output = StringBuilder()
        val overflow = java.util.concurrent.atomic
            .AtomicBoolean()
        val fixtureReady = java.util.concurrent.CountDownLatch(1)
        val pump = Thread.ofPlatform().unstarted {
            child.inputStream.bufferedReader().useLines { lines ->
                lines.forEach { line ->
                    if (line == "MANAGED_T4_CHILD_READY") fixtureReady.countDown()
                    if (output.length + line.length < 1_000_000) output.appendLine(line) else overflow.set(true)
                }
            }
        }
        val descendants = child.toHandle().descendants().toList()
        pump.start()
        var primary: Throwable? = null
        try {
            val pipes = if (mode.startsWith("t4")) handoffT4ChildPipes(child, alternateLoader, fixtureReady) else emptyList()
            assertTrue(child.waitFor(30, TimeUnit.SECONDS), "child timed out")
            pump.join(5000)
            assertFalse(pump.isAlive, "output pump still running")
            if (mode.startsWith("t4")) verifyT4ChildPipesClosed(pipes, output)
            assertFalse(overflow.get(), "child output exceeded bound")
            verifyChildExitStatus(child, mode, alternateLoader, output)
            assertTrue(descendants.none { it.isAlive }, "observed child descendant still alive")
            println("MANAGED_CHILD_REAPED pid=${child.pid()} exit=${child.exitValue()} observedDescendants=${descendants.size} pumpAlive=${pump.isAlive}")
        } catch (failure: Throwable) {
            primary = failure
        }
        primary = teardownChildProcess(child, pump, output, overflow, primary)
        primary?.let { throw it }
        return output.toString()
    }

    private fun buildChildCommand(
        classpath: List<String>,
        mode: String,
        alternateLoader: Boolean,
        expectedOverride: String?,
        argumentsOverride: String?,
        childArgs: List<String>,
    ): List<String> {
        val command = mutableListOf(
            java.nio.file.Path
                .of(System.getProperty("java.home"), "bin", "java")
                .toString(),
        )
        if (alternateLoader) command.add("-Djava.system.class.loader=io.mazewall.ffi.internal.OwnedStackScopingPackagedFixture\$DelegatingLoader")
        if (mode == "valid" || mode.startsWith("t4")) command.add("-Xlog:class+load=info:stdout")
        if (mode.startsWith("t4")) {
            command.addAll(
                listOf(
                    "-XX:+DisableAttachMechanism",
                    "-XX:-EnableDynamicAgentLoading",
                    "-Xshare:off",
                    "-XX:+UnlockExperimentalVMOptions",
                    "-XX:-EnableJVMCI",
                    "--enable-native-access=ALL-UNNAMED",
                    "--add-opens=java.base/sun.nio.fs=ALL-UNNAMED",
                    "-Dmazewall.fixture.expected=" + (expectedOverride ?: requireNotNull(System.getProperty("mazewall.managed.t4.fixture.expected"))),
                    "-Dmazewall.fixture.vmArguments=" + (argumentsOverride ?: requireNotNull(System.getProperty("mazewall.managed.t4.fixture.vmArguments"))),
                    "-agentpath:" + requireNotNull(System.getProperty("mazewall.managed.t4.fixture.agent")) + "=live-stack=only",
                ),
            )
        }
        if (mode == "producer") command.add("--enable-native-access=ALL-UNNAMED")
        command.addAll(listOf("-cp", classpath.joinToString(java.io.File.pathSeparator), "io.mazewall.ffi.internal.OwnedStackScopingPackagedFixture"))
        if (mode != "valid") command.add(mode)
        command.addAll(childArgs)
        return command
    }

    private fun handoffT4ChildPipes(
        child: Process,
        alternateLoader: Boolean,
        fixtureReady: java.util.concurrent.CountDownLatch,
    ): List<Pair<java.nio.file.Path, String>> {
        if (!alternateLoader) check(fixtureReady.await(15, TimeUnit.SECONDS)) { "fixture did not reach parent handoff" }
        val childFd = java.nio.file.Path
            .of("/proc", child.pid().toString(), "fd")
        val pipeNames = listOf("0", "1").map {
            java.nio.file.Files
            .readSymbolicLink(childFd.resolve(it))
            .toString()
        }
        check(pipeNames.distinct().size == 2 && pipeNames.all { it.startsWith("pipe:[") })
        val pipes = java.nio.file.Files
            .list(
                java.nio.file.Path
            .of("/proc/self/fd"),
            ).use { paths ->
            val candidates = paths.toList()
            pipeNames.map { pipe -> findSingleOwnedPipeFd(candidates, pipe) }
        }
        if (!alternateLoader) child.outputStream.write(71)
        child.outputStream.close()
        return pipes
    }

    private fun findSingleOwnedPipeFd(
        candidates: List<java.nio.file.Path>,
        pipe: String,
    ): Pair<java.nio.file.Path, String> {
        val matches = candidates.filter { path ->
            try {
                java.nio.file.Files
                    .readSymbolicLink(path)
                    .toString() == pipe
            } catch (_: java.nio.file.NoSuchFileException) {
                false
            }
        }
        check(matches.size == 1) { "owned parent pipe descriptor unavailable or ambiguous: $pipe" }
        return matches.single() to pipe
    }

    private fun verifyT4ChildPipesClosed(
        pipes: List<Pair<java.nio.file.Path, String>>,
        output: StringBuilder,
    ) {
        for ((fd, original) in pipes) {
            val current = try {
                java.nio.file.Files
                    .readSymbolicLink(fd)
                    .toString()
            } catch (_: java.nio.file.NoSuchFileException) {
                null
            }
            check(current != original) { "original owned pipe still open: $fd" }
        }
        output.appendLine("MANAGED_T4_PIPE_RECEIPT count=${pipes.size}")
    }

    private fun verifyChildExitStatus(
        child: Process,
        mode: String,
        alternateLoader: Boolean,
        output: StringBuilder,
    ) {
        if (alternateLoader && mode == "t4-reject-foreign-loader") {
            assertTrue(child.exitValue() != 0, output.toString())
            check(output.contains("mazewall live startup: wrong defining loader")) { output.toString() }
            output.appendLine("MANAGED_T4_EARLY_LOADER_REAPED")
        } else {
            assertEquals(0, child.exitValue(), output.toString())
        }
    }

    private fun teardownChildProcess(
        child: Process,
        pump: Thread,
        output: StringBuilder,
        overflow: java.util.concurrent.atomic.AtomicBoolean,
        primary: Throwable?,
    ): Throwable? {
        try {
            if (child.isAlive) {
                child.destroyForcibly()
                child.waitFor(5, TimeUnit.SECONDS)
            }
            pump.join(5000)
            assertFalse(child.isAlive, "child still alive after teardown")
            assertFalse(pump.isAlive, "output pump still running after teardown")
        } catch (teardown: Throwable) {
            if (teardown is InterruptedException) Thread.currentThread().interrupt()
            val failure = primary ?: throw teardown
            runCatching { System.err.println("MANAGED_T4_TEARDOWN_FAILURE") }
            if (teardown !== failure) runCatching { failure.addSuppressed(teardown) }
        }
        if (primary != null && !pump.isAlive) {
            runCatching {
                primary.addSuppressed(IllegalStateException("Captured child output after pump exit (overflow=${overflow.get()}):\n$output"))
            }
        }
        return primary
    }
}
