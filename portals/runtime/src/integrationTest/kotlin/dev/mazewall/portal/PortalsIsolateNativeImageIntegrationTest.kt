@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class, dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal

import dev.mazewall.portal.spi.PosixPathTrust
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import test.nativeimg.NativeMathService
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.HexFormat
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.jar.JarFile
import javax.tools.ToolProvider

@Execution(ExecutionMode.SAME_THREAD)
internal class PortalsIsolateNativeImageIntegrationTest {
    private val isLinux: Boolean =
        System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

    @Test
    @Timeout(value = 6, unit = TimeUnit.MINUTES)
    fun `Portals isolate launches Path A PortalNativeWorker static binary end to end and rejects tampered sha256`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        val binary = resolveOrBuildNativeMathWorker(tempDir)
        val sha256 = computeSha256(binary)

        // Tampered SHA-256 must fail closed before launching the native worker.
        val tamperedDigest = if (sha256.startsWith("0")) "1" + sha256.drop(1) else "0" + sha256.drop(1)
        assertThrows(IllegalArgumentException::class.java) {
            Portals.isolate(
                contract = NativeMathService::class.java,
                config =
                    PortalIsolateConfig(
                        limits = PortalRuntimeLimits(workers = 1),
                        nativeImage = PortalNativeImageSpec(binary, tamperedDigest),
                    ),
            )
        }

        val workerPid: Long
        Portals
            .isolate(
                contract = NativeMathService::class.java,
                config =
                    PortalIsolateConfig(
                        limits = PortalRuntimeLimits(workers = 1),
                        nativeImage = PortalNativeImageSpec(binary, sha256),
                    ),
            ).use { portal ->
                val health = portal.warmUp()
                workerPid = health.workerPids.single()
                assertTrue(ProcessHandle.of(workerPid).map(ProcessHandle::isAlive).orElse(false))

                assertEquals(42, portal.service.add(17, 25))
                assertEquals(-5, portal.service.add(10, -15))
                assertEquals("native:hello:mazewall", portal.service.greet("mazewall"))
                assertArrayEquals(byteArrayOf(4, 3, 2, 1), portal.service.reverse(byteArrayOf(1, 2, 3, 4)))
            }

        assertFalse(
            ProcessHandle.of(workerPid).map(ProcessHandle::isAlive).orElse(false),
            "Native worker PID $workerPid remained alive after close()",
        )
    }

    private fun resolveOrBuildNativeMathWorker(tempDir: Path): Path {
        System.getProperty("dev.mazewall.portal.native.isolate.test.binary")?.let { configured ->
            val path = Path.of(configured).toAbsolutePath().normalize()
            assumeTrue(Files.isExecutable(path), "Configured native isolate test binary not executable: $path")
            return path
        }
        val nativeImageBin = findGraalNativeImageExecutable()
        assumeTrue(nativeImageBin != null, "GraalVM native-image not available; skipping Path A native-image build test")
        val gccBin = findExecutableOnPath("gcc")
        assumeTrue(gccBin != null, "gcc not available; skipping Path A native-image build test")
        val runtimeCp = workerRuntimeClasspath()
        val pthreadSource = extractBundledPthreadEntry(tempDir, runtimeCp)
        val contractClassesDir =
            Path.of(
                NativeMathService::class.java
                    .protectionDomain
                    .codeSource
                    .location
                    .toURI(),
            )
        val workerSource = nativeWorkerSource()
        val cacheKey = computeBuildCacheKey(workerSource, pthreadSource, runtimeCp)

        val cacheDir = ensureTrustedCacheDir()
        val cachedBinary = cacheDir.resolve("native-math-worker-$cacheKey")
        if (Files.isRegularFile(cachedBinary, NOFOLLOW_LINKS) && Files.isExecutable(cachedBinary)) {
            return cachedBinary
        }

        val buildDir = Files.createTempDirectory(tempDir, "native-math-build-")
        val srcFile = buildDir.resolve("test/nativeimg/NativeMathWorkerMain.java")
        Files.createDirectories(srcFile.parent)
        Files.writeString(srcFile, workerSource)

        val classesDir = Files.createDirectory(buildDir.resolve("classes"))
        val compileCp = (runtimeCp + listOf(contractClassesDir)).joinToString(File.pathSeparator)
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac required" }
        compiler.getStandardFileManager(null, null, null).use { fm ->
            val errors = java.io.StringWriter()
            val ok =
                compiler
                    .getTask(
                        errors,
                        fm,
                        null,
                        listOf("-d", classesDir.toString(), "-classpath", compileCp),
                        null,
                        fm.getJavaFileObjectsFromPaths(listOf(srcFile)),
                    ).call()
            assertTrue(ok, "javac failed for NativeMathWorkerMain:\n$errors")
        }

        val objFile = buildDir.resolve("portal_native_pthread_entry.o")
        runProcess(
            listOf(
                gccBin!!,
                "-c",
                "-O2",
                "-fPIC",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fstack-protector-strong",
                pthreadSource.toString(),
                "-o",
                objFile.toString(),
            ),
            workDir = buildDir,
            timeoutSeconds = 60L,
        )

        val builtBinary = buildDir.resolve("native-math-worker")
        val cp = (runtimeCp + listOf(contractClassesDir, classesDir)).joinToString(File.pathSeparator)
        runProcess(
            listOf(
                nativeImageBin!!,
                "-Ob",
                "--enable-native-access=ALL-UNNAMED",
                "--initialize-at-build-time=test.nativeimg.NativeMathWorkerMain",
                "-H:+UnlockExperimentalVMOptions",
                "-H:-UseContainerSupport",
                "-H:NativeLinkerOption=$objFile",
                "-H:NativeLinkerOption=-Wl,--wrap=main",
                "-H:NativeLinkerOption=-Wl,-z,noexecstack",
                "-H:NativeLinkerOption=-lpthread",
                "-cp",
                cp,
                "-o",
                builtBinary.toString(),
                "test.nativeimg.NativeMathWorkerMain",
            ),
            workDir = buildDir,
            timeoutSeconds = 300L,
        )

        val staged = cacheDir.resolve("native-math-worker-$cacheKey.tmp.${ProcessHandle.current().pid()}")
        Files.copy(builtBinary, staged, StandardCopyOption.REPLACE_EXISTING)
        Files.setPosixFilePermissions(staged, PosixFilePermissions.fromString("r-x------"))
        Files.move(staged, cachedBinary, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
        return cachedBinary
    }

    private fun nativeWorkerSource(): String =
        """
        package test.nativeimg;

        import dev.mazewall.portal.Capability;
        import dev.mazewall.portal.wire.PortalCodec;
        import dev.mazewall.portal.wire.PortalRequestWriter;
        import dev.mazewall.portal.worker.PortalNativeWorker;
        import java.util.List;

        public final class NativeMathWorkerMain {
            private static final int ADD_ID = PortalNativeWorker.methodId(NativeMathService.class, "add", int.class, int.class);
            private static final int GREET_ID = PortalNativeWorker.methodId(NativeMathService.class, "greet", String.class);
            private static final int REVERSE_ID = PortalNativeWorker.methodId(NativeMathService.class, "reverse", byte[].class);

            public static void main(String[] args) {
                PortalNativeWorker.run(args, NativeMathWorkerMain::dispatch);
            }

            private static byte[] dispatch(int methodId, byte[] payload, List<Capability.ReadFd> capabilities) {
                PortalCodec.Reader reader = new PortalCodec.Reader(payload, "native-math");
                if (methodId == ADD_ID) {
                    int sum = reader.readInt() + reader.readInt();
                    reader.requireExhausted();
                    PortalRequestWriter writer = PortalRequestWriter.forReply();
                    writer.writeInt(sum);
                    return writer.toByteArray();
                }
                if (methodId == GREET_ID) {
                    String name = reader.string();
                    reader.requireExhausted();
                    PortalRequestWriter writer = PortalRequestWriter.forReply();
                    writer.string("native:hello:" + name);
                    return writer.toByteArray();
                }
                if (methodId == REVERSE_ID) {
                    byte[] data = reader.bytes();
                    reader.requireExhausted();
                    byte[] reversed = new byte[data.length];
                    for (int i = 0; i < data.length; i++) {
                        reversed[i] = data[data.length - 1 - i];
                    }
                    PortalRequestWriter writer = PortalRequestWriter.forReply();
                    writer.bytes(reversed);
                    return writer.toByteArray();
                }
                throw new IllegalArgumentException("Unknown methodId: " + methodId);
            }
        }
        """.trimIndent()

    private fun ensureTrustedCacheDir(): Path {
        val base = System.getenv("XDG_RUNTIME_DIR")?.takeIf { it.isNotBlank() }?.let(Path::of) ?: Path.of("/tmp")
        val dir = base.resolve("mazewall-native-isolate-test-${PosixPathTrust.currentUid()}")
        if (!Files.exists(dir, NOFOLLOW_LINKS)) {
            Files.createDirectory(dir, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        } else {
            Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"))
        }
        return dir.toRealPath(NOFOLLOW_LINKS)
    }

    private fun computeBuildCacheKey(
        workerSource: String,
        pthreadSource: Path,
        runtimeCp: List<Path>,
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(workerSource.toByteArray(Charsets.UTF_8))
        digest.update(Files.readAllBytes(pthreadSource))
        for (jar in runtimeCp.sorted()) {
            digest.update(jar.fileName.toString().toByteArray(Charsets.UTF_8))
            digest.update(computeSha256(jar).toByteArray(Charsets.US_ASCII))
        }
        return HexFormat.of().formatHex(digest.digest()).take(16)
    }

    private fun runProcess(
        command: List<String>,
        workDir: Path,
        timeoutSeconds: Long,
    ) {
        val logFile = Files.createTempFile(workDir, "native-build-", ".log")
        val process =
            ProcessBuilder(command)
                .redirectErrorStream(true)
                .redirectOutput(logFile.toFile())
                .start()
        val finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS)
        if (!finished) {
            process.destroyForcibly()
            process.waitFor(5, TimeUnit.SECONDS)
            val output = Files.readString(logFile)
            error("Command timed out after ${timeoutSeconds}s: ${command.first()}\n$output")
        }
        val output = Files.readString(logFile)
        assertEquals(0, process.exitValue(), "Command failed (${command.first()}):\n$output")
    }

    private fun findGraalNativeImageExecutable(): String? {
        val userHome = System.getProperty("user.home")
        val candidates =
            listOfNotNull(
                System.getenv("GRAALVM_HOME")?.let { "$it/bin/native-image" },
                System.getenv("JAVA_HOME")?.let { "$it/bin/native-image" },
                userHome?.let { "$it/.sdkman/candidates/java/current/bin/native-image" },
            )
        return candidates.firstOrNull { File(it).canExecute() } ?: findExecutableOnPath("native-image")
    }

    private fun findExecutableOnPath(name: String): String? =
        System
            .getenv("PATH")
            ?.split(File.pathSeparator)
            ?.map { "$it/$name" }
            ?.firstOrNull { File(it).canExecute() }

    private fun extractBundledPthreadEntry(
        tempDir: Path,
        runtimeCp: List<Path>,
    ): Path {
        val resourcePath = "META-INF/mazewall/native/portal_native_pthread_entry.c"
        val out = tempDir.resolve("portal_native_pthread_entry.c")
        for (entry in runtimeCp) {
            if (!Files.isRegularFile(entry) || !entry.fileName.toString().endsWith(".jar")) continue
            JarFile(entry.toFile()).use { jar ->
                val zipEntry = jar.getJarEntry(resourcePath) ?: return@use
                jar.getInputStream(zipEntry).use { input ->
                    Files.copy(input, out, StandardCopyOption.REPLACE_EXISTING)
                }
                return out
            }
        }
        error("Bundled $resourcePath not found in portals-worker JAR on classpath: $runtimeCp")
    }

    private fun computeSha256(path: Path): String {
        val digest = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path, NOFOLLOW_LINKS).use { input ->
            val buf = ByteArray(8192)
            while (true) {
                val read = input.read(buf)
                if (read < 0) break
                digest.update(buf, 0, read)
            }
        }
        return HexFormat.of().formatHex(digest.digest())
    }

    private fun workerRuntimeClasspath(): List<Path> =
        System
            .getProperty("dev.mazewall.portal.worker.classpath")
            .split(File.pathSeparatorChar)
            .filter { it.isNotBlank() }
            .map(Path::of)
}
