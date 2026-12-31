@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.codegen

import dev.mazewall.platform.subprocess.ElfDynamicDependencyParser
import dev.mazewall.portal.PortalNativeImageSpec
import dev.mazewall.portal.spi.PosixPathTrust
import org.gradle.api.Action
import org.gradle.api.GradleException
import org.gradle.process.ExecOperations
import org.gradle.process.ExecResult
import org.gradle.process.ExecSpec
import org.gradle.process.JavaExecSpec
import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.HexFormat
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

class PortalNativeWorkerBuildTaskTest {
    @Test
    fun `invokes mandatory gcc and native-image flags, runs ELF preflight, sets 0500, and writes trusted sha256`(
        @TempDir tempDir: Path,
    ) {
        Files.setPosixFilePermissions(tempDir, PosixPathTrust.PRIVATE_DIR_PERMISSIONS)
        val workerJar = createWorkerJarWithTrampoline(tempDir.resolve("portals-worker.jar"), "/* trampoline */\n")
        val outputBinary = tempDir.resolve("out/math-worker")
        val digestFile = tempDir.resolve("out/math-worker.sha256")
        val task = createBuildTask(tempDir, workerJar, outputBinary, digestFile)
        task.extraNativeImageArgs.add("-Ob")
        task.nativeLinkerOptions.add("-Wl,--as-needed")

        val validElf =
            buildSyntheticElf64(
                machine = ElfDynamicDependencyParser.EM_X86_64,
                needed = listOf("libc.so.6", "libpthread.so.0", "libz.so.1"),
                interpreter = "/lib64/ld-linux-x86-64.so.2",
            )
        val fakeExec = RecordingExecOperations(elfBytesToWrite = validElf)

        task.executeBuild(
            exec = fakeExec,
            envLookup = { null },
            sysPropLookup = { null },
            expectedMachine = ElfDynamicDependencyParser.EM_X86_64,
        )

        assertEquals(2, fakeExec.invocations.size)
        val gccCall = fakeExec.invocations[0]
        val nativeImageCall = fakeExec.invocations[1]

        // 1. Trampoline unpacked inside task temporaryDir (NEVER /tmp directly outside task tempDir).
        val taskTempDir = task.temporaryDir
            .toPath()
            .toAbsolutePath()
            .normalize()
        val unpackedSource = Path.of(gccCall.commandLine[gccCall.commandLine.size - 3]).toAbsolutePath().normalize()
        assertTrue(unpackedSource.startsWith(taskTempDir), "Trampoline must unpack inside task temporaryDir: $unpackedSource vs $taskTempDir")
        assertTrue(
            gccCall.workingDir
            .toPath()
            .toAbsolutePath()
            .normalize()
            .startsWith(taskTempDir),
        )
        assertEquals("/* trampoline */\n", fakeExec.observedTrampolineSourceText)

        // 2. Mandatory hardened gcc flags.
        assertEquals("gcc", gccCall.commandLine[0])
        for (flag in listOf("-c", "-O2", "-fPIC", "-Wall", "-Wextra", "-Werror", "-fstack-protector-strong")) {
            assertTrue(flag in gccCall.commandLine, "Missing mandatory gcc flag '$flag': ${gccCall.commandLine}")
        }

        // 3. Mandatory GraalVM native-image flags.
        val objPath = gccCall.commandLine.last()
        assertEquals("/opt/graalvm/bin/native-image", nativeImageCall.commandLine[0])
        for (
            flag in listOf(
                "--enable-native-access=ALL-UNNAMED",
                "-H:+UnlockExperimentalVMOptions",
                "-H:-UseContainerSupport",
                "-H:NativeLinkerOption=$objPath",
                "-H:NativeLinkerOption=-Wl,--wrap=main",
                "-H:NativeLinkerOption=-Wl,-z,noexecstack",
                "-H:NativeLinkerOption=-lpthread",
                "-H:NativeLinkerOption=-Wl,--as-needed",
                "-Ob",
                "-cp",
                "-o",
                "example.MathServiceNativeWorkerMain",
            )
        ) {
            assertTrue(flag in nativeImageCall.commandLine, "Missing mandatory native-image flag '$flag': ${nativeImageCall.commandLine}")
        }
        // User-supplied extra args and linker options must precede mandatory security flags (defense in depth).
        val extraIdx = nativeImageCall.commandLine.indexOf("-Ob")
        val userLinkerIdx = nativeImageCall.commandLine.indexOf("-H:NativeLinkerOption=-Wl,--as-needed")
        val noContainerIdx = nativeImageCall.commandLine.indexOf("-H:-UseContainerSupport")
        val noExecStackIdx = nativeImageCall.commandLine.indexOf("-H:NativeLinkerOption=-Wl,-z,noexecstack")
        assertTrue(extraIdx in 1 until noContainerIdx, "extraNativeImageArgs must precede mandatory -H:-UseContainerSupport")
        assertTrue(userLinkerIdx in 1 until noExecStackIdx, "nativeLinkerOptions must precede mandatory -Wl,-z,noexecstack")

        // 4. Published with 0500 binary + 0400 digestFile, directly consumable by PortalNativeImageSpec.fromDigestFile!
        assertEquals("r-x------", PosixFilePermissions.toString(Files.getPosixFilePermissions(outputBinary)))
        assertEquals("r--------", PosixFilePermissions.toString(Files.getPosixFilePermissions(digestFile)))
        val expectedSha = sha256Hex(validElf)
        assertEquals("$expectedSha  math-worker\n", Files.readString(digestFile))

        val loadedSpec = PortalNativeImageSpec.fromDigestFile(outputBinary)
        assertEquals(outputBinary, loadedSpec.binaryPath)
        assertEquals(expectedSha, loadedSpec.normalizedSha256)

        // 5. Rebuilding over existing 0500 binary and 0400 sidecar succeeds cleanly and updates digest.
        val updatedElf =
            buildSyntheticElf64(
                machine = ElfDynamicDependencyParser.EM_X86_64,
                needed = listOf("libc.so.6", "libm.so.6"),
                interpreter = "/lib64/ld-linux-x86-64.so.2",
            )
        task.executeBuild(
            exec = RecordingExecOperations(elfBytesToWrite = updatedElf),
            envLookup = { null },
            sysPropLookup = { null },
            expectedMachine = ElfDynamicDependencyParser.EM_X86_64,
        )
        assertEquals(sha256Hex(updatedElf), PortalNativeImageSpec.fromDigestFile(outputBinary).normalizedSha256)
    }

    @Test
    fun `ELF64 preflight enforces allowedDependencies, rejects DT_RUNPATH and bad PT_INTERP, and preserves prior output`(
        @TempDir tempDir: Path,
    ) {
        Files.setPosixFilePermissions(tempDir, PosixPathTrust.PRIVATE_DIR_PERMISSIONS)
        val workerJar = createWorkerJarWithTrampoline(tempDir.resolve("portals-worker.jar"), "/* c */\n")
        val outputBinary = tempDir.resolve("out/extra-worker")
        val digestFile = tempDir.resolve("out/extra-worker.sha256")
        val task = createBuildTask(tempDir, workerJar, outputBinary, digestFile)

        // Unlisted DT_NEEDED (libzstd.so.1) fails closed before publishing.
        val extraDepElf =
            buildSyntheticElf64(
                machine = ElfDynamicDependencyParser.EM_X86_64,
                needed = listOf("libc.so.6", "libzstd.so.1"),
                interpreter = "/lib64/ld-linux-x86-64.so.2",
            )
        val unlistedErr =
            assertThrows(IllegalArgumentException::class.java) {
                task.executeBuild(
                    exec = RecordingExecOperations(elfBytesToWrite = extraDepElf),
                    expectedMachine = ElfDynamicDependencyParser.EM_X86_64,
                )
            }
        assertTrue("libzstd.so.1" in unlistedErr.message.orEmpty(), unlistedErr.message)
        assertFalse(Files.exists(outputBinary))
        assertFalse(Files.exists(digestFile))

        // Opting in via allowedDependencies succeeds and publishes 0500 binary + .sha256.
        task.allowedDependencies.add("libzstd.so.1")
        task.executeBuild(
            exec = RecordingExecOperations(elfBytesToWrite = extraDepElf),
            expectedMachine = ElfDynamicDependencyParser.EM_X86_64,
        )
        val publishedSha = PortalNativeImageSpec.fromDigestFile(outputBinary).normalizedSha256
        assertEquals(sha256Hex(extraDepElf), publishedSha)

        // DT_RUNPATH fails closed and does NOT clobber previously published output!
        val runpathElf =
            buildSyntheticElf64(
                machine = ElfDynamicDependencyParser.EM_X86_64,
                needed = listOf("libc.so.6"),
                interpreter = "/lib64/ld-linux-x86-64.so.2",
                extraDynEntries = listOf(29L to 1L), // DT_RUNPATH
            )
        val runpathErr =
            assertThrows(IllegalArgumentException::class.java) {
                task.executeBuild(
                    exec = RecordingExecOperations(elfBytesToWrite = runpathElf),
                    expectedMachine = ElfDynamicDependencyParser.EM_X86_64,
                )
            }
        assertTrue("DT_RUNPATH" in runpathErr.message.orEmpty(), runpathErr.message)
        assertEquals(publishedSha, PortalNativeImageSpec.fromDigestFile(outputBinary).normalizedSha256)

        // Disallowed PT_INTERP fails closed.
        val badInterpElf =
            buildSyntheticElf64(
                machine = ElfDynamicDependencyParser.EM_X86_64,
                needed = listOf("libc.so.6"),
                interpreter = "/tmp/evil-ld.so",
            )
        val interpErr =
            assertThrows(IllegalArgumentException::class.java) {
                task.executeBuild(
                    exec = RecordingExecOperations(elfBytesToWrite = badInterpElf),
                    expectedMachine = ElfDynamicDependencyParser.EM_X86_64,
                )
            }
        assertTrue("PT_INTERP" in interpErr.message.orEmpty(), interpErr.message)
    }

    @Test
    fun `fails closed on missing trampoline resource, missing native-image, and forbidden flags`(
        @TempDir tempDir: Path,
    ) {
        val emptyJar = tempDir.resolve("empty.jar")
        JarOutputStream(Files.newOutputStream(emptyJar)).use { jar ->
            jar.putNextEntry(JarEntry("dummy.txt"))
            jar.write("hi".toByteArray())
            jar.closeEntry()
        }
        val outputBinary = tempDir.resolve("out/worker")
        val digestFile = tempDir.resolve("out/worker.sha256")
        val task = createBuildTask(tempDir, emptyJar, outputBinary, digestFile)

        val missingTrampoline =
            assertThrows(GradleException::class.java) {
                task.executeBuild(
                    exec = RecordingExecOperations(byteArrayOf()),
                    expectedMachine = ElfDynamicDependencyParser.EM_X86_64,
                )
            }
        assertTrue("portal_native_pthread_entry.c" in missingTrampoline.message.orEmpty(), missingTrampoline.message)

        val missingNativeImageTask = createBuildTask(tempDir, emptyJar, outputBinary, digestFile, nativeImageExec = null)
        val missingExec =
            assertThrows(GradleException::class.java) {
                missingNativeImageTask.executeBuild(
                    exec = RecordingExecOperations(byteArrayOf()),
                    envLookup = { null },
                    sysPropLookup = { null },
                    expectedMachine = ElfDynamicDependencyParser.EM_X86_64,
                )
            }
        assertTrue("native-image" in missingExec.message.orEmpty(), missingExec.message)

        val workerJar = createWorkerJarWithTrampoline(tempDir.resolve("worker.jar"), "/* c */\n")
        val badArgTask = createBuildTask(tempDir, workerJar, outputBinary, digestFile)
        badArgTask.extraNativeImageArgs.add("-H:+UseContainerSupport")
        assertThrows(IllegalArgumentException::class.java) {
            badArgTask.executeBuild(RecordingExecOperations(byteArrayOf()), expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }

        val badLinkerTask = createBuildTask(tempDir, workerJar, outputBinary, digestFile)
        badLinkerTask.nativeLinkerOptions.add("-Wl,-z,execstack")
        assertThrows(IllegalArgumentException::class.java) {
            badLinkerTask.executeBuild(RecordingExecOperations(byteArrayOf()), expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }

        val badDepTask = createBuildTask(tempDir, workerJar, outputBinary, digestFile)
        badDepTask.allowedDependencies.add("../evil.so")
        assertThrows(IllegalArgumentException::class.java) {
            badDepTask.executeBuild(RecordingExecOperations(byteArrayOf()), expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }
    }

    @Test
    fun `rejects flag validation bypasses for execstack, UseContainerSupport, classpath, output, and response files`(
        @TempDir tempDir: Path,
    ) {
        Files.setPosixFilePermissions(tempDir, PosixPathTrust.PRIVATE_DIR_PERMISSIONS)
        val workerJar = createWorkerJarWithTrampoline(tempDir.resolve("worker.jar"), "/* c */\n")
        val outputBinary = tempDir.resolve("out/worker")
        val digestFile = tempDir.resolve("out/worker.sha256")

        val forbiddenLinkerOptions =
            listOf(
                "-Wl,-z,execstack",
                "-Wl,-z,noexecstack,-z,execstack",
                "-Wl,-z,EXECSTACK",
                "-Wl,-z,NOEXECSTACK,-z,EXECSTACK",
                "-zexecstack",
                "@evil.rsp",
                "-Wl,@evil.rsp",
            )
        for (badOpt in forbiddenLinkerOptions) {
            val task = createBuildTask(tempDir, workerJar, outputBinary, digestFile)
            task.nativeLinkerOptions.add(badOpt)
            assertThrows(IllegalArgumentException::class.java, {
                task.executeBuild(RecordingExecOperations(byteArrayOf()), expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
            }, "Expected nativeLinkerOptions to reject '$badOpt'")
        }

        val forbiddenExtraArgs =
            listOf(
                "-H:NativeLinkerOption=-Wl,-z,execstack",
                "-H:NativeLinkerOption=-Wl,-z,noexecstack,-z,execstack",
                "-H:NativeLinkerOption=-Wl,-z,EXECSTACK",
                "-H:NativeLinkerOption",
                "-H:NativeLinkerOption=",
                "-H:NativeLinkerOption=@evil.rsp",
                "-H:NativeLinkerOption=-Wl,@evil.rsp",
                "-H:+UseContainerSupport",
                "-H:UseContainerSupport=true",
                "-H:±UseContainerSupport",
                "-H:+USECONTAINERSUPPORT",
                "-cp",
                "-cp=/evil",
                "-classpath",
                "-classpath=/evil",
                "--class-path",
                "--class-path=/evil",
                "-o",
                "-o=/evil",
                "-H:Name=evil",
                "-H:Path=/evil",
                "-H:Class=evil.Main",
                "-H:-UnlockExperimentalVMOptions",
                "-H:UnlockExperimentalVMOptions=false",
                "-Wl,-z,execstack",
                "@evil.args",
            )
        for (badArg in forbiddenExtraArgs) {
            val task = createBuildTask(tempDir, workerJar, outputBinary, digestFile)
            task.extraNativeImageArgs.add(badArg)
            assertThrows(IllegalArgumentException::class.java, {
                task.executeBuild(RecordingExecOperations(byteArrayOf()), expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
            }, "Expected extraNativeImageArgs to reject '$badArg'")
        }

        // Benign explicit noexecstack and safe -H:NativeLinkerOption entries remain allowed.
        val benignTask = createBuildTask(tempDir, workerJar, outputBinary, digestFile)
        benignTask.nativeLinkerOptions.add("-Wl,-z,noexecstack")
        benignTask.extraNativeImageArgs.add("-H:NativeLinkerOption=-Wl,--as-needed")
        val validElf =
            buildSyntheticElf64(
                machine = ElfDynamicDependencyParser.EM_X86_64,
                needed = listOf("libc.so.6"),
                interpreter = "/lib64/ld-linux-x86-64.so.2",
            )
        benignTask.executeBuild(
            exec = RecordingExecOperations(validElf),
            expectedMachine = ElfDynamicDependencyParser.EM_X86_64,
        )
        assertTrue(Files.isRegularFile(outputBinary))
    }

    @Test
    fun `discovers native-image via env lookup and rejects invalid outputs or compiler names`(
        @TempDir tempDir: Path,
    ) {
        Files.setPosixFilePermissions(tempDir, PosixPathTrust.PRIVATE_DIR_PERMISSIONS)
        val workerJar = createWorkerJarWithTrampoline(tempDir.resolve("worker.jar"), "/* c */\n")
        val fakeGraalBin = Files.createDirectories(tempDir.resolve("graal/bin")).resolve("native-image")
        Files.writeString(fakeGraalBin, "#!/bin/sh\n")
        Files.setPosixFilePermissions(fakeGraalBin, PosixFilePermissions.fromString("r-x------"))

        val validElf =
            buildSyntheticElf64(
                machine = ElfDynamicDependencyParser.EM_X86_64,
                needed = listOf("libc.so.6"),
                interpreter = "/lib64/ld-linux-x86-64.so.2",
            )
        val outputBinary = tempDir.resolve("out/discovered")
        val digestFile = tempDir.resolve("out/discovered.sha256")
        val discoveredTask = createBuildTask(tempDir, workerJar, outputBinary, digestFile, nativeImageExec = null)
        val exec = RecordingExecOperations(validElf)
        discoveredTask.executeBuild(
            exec = exec,
            envLookup = { key -> if (key == "GRAALVM_HOME") tempDir.resolve("graal").toString() else null },
            sysPropLookup = { null },
            expectedMachine = ElfDynamicDependencyParser.EM_X86_64,
        )
        assertEquals(fakeGraalBin.toString(), exec.invocations[1].commandLine[0])

        val sameDestTask = createBuildTask(tempDir, workerJar, outputBinary, outputBinary)
        assertThrows(IllegalArgumentException::class.java) {
            sameDestTask.executeBuild(RecordingExecOperations(validElf), expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }

        val symlinkDest = tempDir.resolve("out/symlink-worker")
        Files.createSymbolicLink(symlinkDest, outputBinary)
        val symlinkTask = createBuildTask(tempDir, workerJar, symlinkDest, tempDir.resolve("out/symlink-worker.sha256"))
        assertThrows(IllegalArgumentException::class.java) {
            symlinkTask.executeBuild(RecordingExecOperations(validElf), expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }

        val blankCompilerTask = createBuildTask(tempDir, workerJar, tempDir.resolve("out/w2"), tempDir.resolve("out/w2.sha256"))
        blankCompilerTask.cCompiler.set("  ")
        assertThrows(IllegalArgumentException::class.java) {
            blankCompilerTask.executeBuild(RecordingExecOperations(validElf), expectedMachine = ElfDynamicDependencyParser.EM_X86_64)
        }
    }

    private fun createBuildTask(
        tempDir: Path,
        workerJar: Path,
        outputBinary: Path,
        digestFile: Path,
        nativeImageExec: String? = "/opt/graalvm/bin/native-image",
    ): PortalNativeWorkerBuildTask {
        val project = ProjectBuilder.builder().withProjectDir(tempDir.toFile()).build()
        val task = project.tasks.register("buildNativeWorkerTest", PortalNativeWorkerBuildTask::class.java).get()
        task.mainClassName.set("example.MathServiceNativeWorkerMain")
        task.workerClasspath.from(workerJar.toFile())
        task.cCompiler.set("gcc")
        if (nativeImageExec != null) {
            task.nativeImageExecutable.set(nativeImageExec)
        }
        task.outputBinary.set(outputBinary.toFile())
        task.digestFile.set(digestFile.toFile())
        return task
    }
}

private fun createWorkerJarWithTrampoline(
    jarPath: Path,
    cSource: String,
): Path {
    JarOutputStream(Files.newOutputStream(jarPath)).use { jar ->
        jar.putNextEntry(JarEntry(PortalNativeWorkerBuildTask.PTHREAD_ENTRY_RESOURCE))
        jar.write(cSource.toByteArray(Charsets.UTF_8))
        jar.closeEntry()
    }
    return jarPath
}

private fun sha256Hex(bytes: ByteArray): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

private data class RecordedExec(
    val commandLine: List<String>,
    val workingDir: File,
)

private class RecordingExecOperations(
    private val elfBytesToWrite: ByteArray,
) : ExecOperations {
    val invocations: MutableList<RecordedExec> = mutableListOf()
    var observedTrampolineSourceText: String? = null

    override fun exec(action: Action<in ExecSpec>): ExecResult {
        val spec = FakeExecSpec()
        action.execute(spec)
        val cmd = spec.commandLine.toList()
        val dir = spec.workingDir
        invocations.add(RecordedExec(cmd, dir))
        val outIdx = cmd.indexOf("-o")
        if (outIdx >= 0 && outIdx + 1 < cmd.size) {
            val outPath = Path.of(cmd[outIdx + 1])
            if (cmd.first().endsWith("gcc")) {
                val srcPath = Path.of(cmd[outIdx - 1])
                observedTrampolineSourceText = Files.readString(srcPath)
                Files.write(outPath, byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()))
            } else {
                Files.write(outPath, elfBytesToWrite)
            }
        }
        return object : ExecResult {
            override fun getExitValue(): Int = 0

            override fun assertNormalExitValue(): ExecResult = this

            override fun rethrowFailure(): ExecResult = this
        }
    }

    override fun javaexec(action: Action<in JavaExecSpec>): ExecResult = throw UnsupportedOperationException("javaexec not expected")
}

private class FakeExecSpec : ExecSpec {
    private var cmd: MutableList<String> = mutableListOf()
    private var workDir: File = File(".")
    private var env: MutableMap<String, Any> = linkedMapOf()
    private var ignoreExit: Boolean = false
    private var stdIn: InputStream = InputStream.nullInputStream()
    private var stdOut: OutputStream = OutputStream.nullOutputStream()
    private var stdErr: OutputStream = OutputStream.nullOutputStream()

    override fun setCommandLine(args: List<String>) {
        cmd = args.toMutableList()
    }

    override fun setCommandLine(args: Iterable<*>) {
        cmd = args.map { it.toString() }.toMutableList()
    }

    override fun setCommandLine(vararg args: Any) {
        cmd = args.map { it.toString() }.toMutableList()
    }

    override fun commandLine(vararg args: Any): ExecSpec {
        cmd = args.map { it.toString() }.toMutableList()
        return this
    }

    override fun commandLine(args: Iterable<*>): ExecSpec {
        cmd = args.map { it.toString() }.toMutableList()
        return this
    }

    override fun getCommandLine(): List<String> = cmd.toList()

    override fun args(vararg args: Any): ExecSpec {
        args.forEach { cmd.add(it.toString()) }
        return this
    }

    override fun args(args: Iterable<*>): ExecSpec {
        args.forEach { cmd.add(it.toString()) }
        return this
    }

    override fun setArgs(args: List<String>?): ExecSpec {
        val exe = cmd.firstOrNull()
        cmd = mutableListOf()
        if (exe != null) cmd.add(exe)
        args?.let(cmd::addAll)
        return this
    }

    override fun setArgs(args: Iterable<*>?): ExecSpec = setArgs(args?.map { it.toString() })

    override fun getArgs(): List<String> = if (cmd.size > 1) cmd.drop(1) else emptyList()

    override fun getArgumentProviders(): MutableList<org.gradle.process.CommandLineArgumentProvider> = mutableListOf()

    override fun getExecutable(): String? = cmd.firstOrNull()

    override fun setExecutable(executable: String?) {
        applyExecutable(executable)
    }

    override fun setExecutable(executable: Any) {
        applyExecutable(executable.toString())
    }

    override fun executable(executable: Any): ExecSpec {
        applyExecutable(executable.toString())
        return this
    }

    private fun applyExecutable(executable: String?) {
        if (executable == null) return
        if (cmd.isEmpty()) cmd.add(executable) else cmd[0] = executable
    }

    override fun getWorkingDirectory(): org.gradle.api.file.DirectoryProperty = throw UnsupportedOperationException("workingDirectory property unused")

    override fun getWorkingDir(): File = workDir

    override fun setWorkingDir(dir: File) {
        workDir = dir
    }

    override fun setWorkingDir(dir: Any) {
        workDir = File(dir.toString())
    }

    override fun workingDir(dir: Any): ExecSpec {
        setWorkingDir(dir)
        return this
    }

    override fun getEnvironment(): MutableMap<String, Any> = env

    override fun setEnvironment(environmentVariables: Map<String, *>) {
        env = environmentVariables.mapValues { it.value as Any }.toMutableMap()
    }

    override fun environment(environmentVariables: Map<String, *>): ExecSpec {
        environmentVariables.forEach { (k, v) -> if (v != null) env[k] = v }
        return this
    }

    override fun environment(
        name: String,
        value: Any,
    ): ExecSpec {
        env[name] = value
        return this
    }

    override fun copyTo(options: org.gradle.process.ProcessForkOptions): org.gradle.process.ProcessForkOptions = options

    override fun setIgnoreExitValue(ignoreExitValue: Boolean): org.gradle.process.BaseExecSpec {
        ignoreExit = ignoreExitValue
        return this
    }

    override fun isIgnoreExitValue(): Boolean = ignoreExit

    override fun setStandardInput(inputStream: InputStream): org.gradle.process.BaseExecSpec {
        stdIn = inputStream
        return this
    }

    override fun getStandardInput(): InputStream = stdIn

    override fun setStandardOutput(outputStream: OutputStream): org.gradle.process.BaseExecSpec {
        stdOut = outputStream
        return this
    }

    override fun getStandardOutput(): OutputStream = stdOut

    override fun setErrorOutput(outputStream: OutputStream): org.gradle.process.BaseExecSpec {
        stdErr = outputStream
        return this
    }

    override fun getErrorOutput(): OutputStream = stdErr
}

private fun buildSyntheticElf64(
    machine: Int,
    needed: List<String>,
    interpreter: String?,
    extraDynEntries: List<Pair<Long, Long>> = emptyList(),
): ByteArray {
    val strtabStream = ArrayList<Byte>()
    strtabStream.add(0)

    fun intern(s: String): Long {
        val offset = strtabStream.size.toLong()
        s.toByteArray(Charsets.US_ASCII).forEach(strtabStream::add)
        strtabStream.add(0)
        return offset
    }
    val neededOffsets = needed.map(::intern)
    val strtabBytes = strtabStream.toByteArray()

    val dynEntries = ArrayList<Pair<Long, Long>>()
    neededOffsets.forEach { dynEntries.add(1L to it) } // DT_NEEDED
    dynEntries.addAll(extraDynEntries)
    val phnum = if (interpreter != null) 3 else 2
    val phoff = 64L
    val phTableSize = phnum * 56L
    val interpBytes = interpreter?.let { it.toByteArray(Charsets.US_ASCII) + byteArrayOf(0) }
    val interpOffset = phoff + phTableSize
    val dynOffset = interpOffset + (interpBytes?.size?.toLong() ?: 0L)
    val totalDynCount = dynEntries.size + 3 // DT_STRTAB, DT_STRSZ, DT_NULL
    val dynSize = totalDynCount * 16L
    val strtabOffset = dynOffset + dynSize
    val vaddrBase = 0x400000L
    val strtabVaddr = vaddrBase + strtabOffset
    val dynVaddr = vaddrBase + dynOffset

    dynEntries.add(5L to strtabVaddr) // DT_STRTAB
    dynEntries.add(10L to strtabBytes.size.toLong()) // DT_STRSZ
    dynEntries.add(0L to 0L) // DT_NULL

    val totalSize = (strtabOffset + strtabBytes.size.toLong()).toInt()
    val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)

    // ELF64 header
    buf.put(0, 0x7F.toByte())
    buf.put(1, 'E'.code.toByte())
    buf.put(2, 'L'.code.toByte())
    buf.put(3, 'F'.code.toByte())
    buf.put(4, 2.toByte()) // ELFCLASS64
    buf.put(5, 1.toByte()) // ELFDATA2LSB
    buf.put(6, 1.toByte()) // EV_CURRENT
    buf.putShort(16, ElfDynamicDependencyParser.ET_DYN.toShort())
    buf.putShort(18, machine.toShort())
    buf.putInt(20, 1)
    buf.putLong(32, phoff)
    buf.putShort(52, 64.toShort())
    buf.putShort(54, 56.toShort())
    buf.putShort(56, phnum.toShort())

    var phPos = phoff.toInt()
    // PT_LOAD covering the entire file
    buf.putInt(phPos, 1)
    buf.putInt(phPos + 4, 5) // PF_R | PF_X
    buf.putLong(phPos + 8, 0L)
    buf.putLong(phPos + 16, vaddrBase)
    buf.putLong(phPos + 24, vaddrBase)
    buf.putLong(phPos + 32, totalSize.toLong())
    buf.putLong(phPos + 40, totalSize.toLong())
    buf.putLong(phPos + 48, 0x1000L)
    phPos += 56

    // PT_DYNAMIC
    buf.putInt(phPos, 2)
    buf.putInt(phPos + 4, 6)
    buf.putLong(phPos + 8, dynOffset)
    buf.putLong(phPos + 16, dynVaddr)
    buf.putLong(phPos + 24, dynVaddr)
    buf.putLong(phPos + 32, dynSize)
    buf.putLong(phPos + 40, dynSize)
    buf.putLong(phPos + 48, 8L)
    phPos += 56

    if (interpBytes != null) {
        buf.putInt(phPos, 3) // PT_INTERP
        buf.putInt(phPos + 4, 4)
        buf.putLong(phPos + 8, interpOffset)
        buf.putLong(phPos + 16, vaddrBase + interpOffset)
        buf.putLong(phPos + 24, vaddrBase + interpOffset)
        buf.putLong(phPos + 32, interpBytes.size.toLong())
        buf.putLong(phPos + 40, interpBytes.size.toLong())
        buf.putLong(phPos + 48, 1L)
        buf.position(interpOffset.toInt())
        buf.put(interpBytes)
    }

    buf.position(dynOffset.toInt())
    for ((tag, value) in dynEntries) {
        buf.putLong(tag)
        buf.putLong(value)
    }
    buf.position(strtabOffset.toInt())
    buf.put(strtabBytes)
    return buf.array()
}
