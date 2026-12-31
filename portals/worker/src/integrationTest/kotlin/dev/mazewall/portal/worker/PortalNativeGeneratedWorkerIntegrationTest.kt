@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal.worker

import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalGrantRoot
import dev.mazewall.portal.PortalGrantRootId
import dev.mazewall.portal.PortalGrantRoots
import dev.mazewall.portal.PortalIsolateConfig
import dev.mazewall.portal.PortalNativeImageSpec
import dev.mazewall.portal.PortalRemoteCallException
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.PortalWorkerStartupException
import dev.mazewall.portal.Portals
import dev.mazewall.portal.processor.PortalNativeEntrypointProcessor
import dev.mazewall.portal.spi.PosixPathTrust
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import test.nativegen.DriftedFullNativeService
import test.nativegen.FullNativeService
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.HexFormat
import java.util.Locale
import java.util.Optional
import java.util.concurrent.TimeUnit
import java.util.jar.JarFile
import javax.tools.StandardLocation
import javax.tools.ToolProvider

/**
 * End-to-end GraalVM 25 Native Image kernel test for turnkey Path A `@PortalNativeEntrypoint`
 * generation: 0 LOC hand-written codec/dispatch, 0 `reflect-config.json`, 0 `--initialize-at-build-time`,
 * running under `ProcAccess.NONE` pre-exec Landlock and strict W^X `TSYNC` Seccomp (`allowMmapExec = false`).
 */
@Execution(ExecutionMode.SAME_THREAD)
internal class PortalNativeGeneratedWorkerIntegrationTest {
    private val isLinux: Boolean =
        System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

    @Test
    @Timeout(value = 6, unit = TimeUnit.MINUTES)
    fun `generated PortalNativeEntrypoint native binary runs full contract under ProcAccess NONE and W^X`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        Files.setPosixFilePermissions(tempDir, PosixPathTrust.PRIVATE_DIR_PERMISSIONS)
        val built = resolveOrBuildGeneratedWorker(tempDir)
        val binary = built.binary

        // 1. Tampered .sha256 sidecar must fail closed before spawning the native worker.
        val tamperedSidecar = tempDir.resolve("tampered.sha256")
        val flippedSha = if (built.sha256.startsWith("0")) "1" + built.sha256.drop(1) else "0" + built.sha256.drop(1)
        Files.writeString(tamperedSidecar, "$flippedSha  ${binary.fileName}\n")
        Files.setPosixFilePermissions(tamperedSidecar, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
        val tamperedErr =
            assertThrows(IllegalArgumentException::class.java) {
                Portals.isolate(
                    contract = FullNativeService::class.java,
                    config =
                        PortalIsolateConfig(
                            limits = PortalRuntimeLimits(workers = 1),
                            nativeImage = PortalNativeImageSpec.fromDigestFile(binary, tamperedSidecar),
                        ),
                )
            }
        assertTrue("SHA-256 mismatch" in tamperedErr.message.orEmpty(), tamperedErr.message)

        // 2. Schema-fingerprint drift fails closed early before containment, surfacing both fingerprints.
        val spec = PortalNativeImageSpec.fromDigestFile(binary)
        val driftFailure =
            assertThrows(PortalWorkerStartupException::class.java) {
                Portals.isolate(
                    contract = DriftedFullNativeService::class.java,
                    config =
                        PortalIsolateConfig(
                            limits = PortalRuntimeLimits(workers = 1),
                            nativeImage = spec,
                        ),
                )
            }
        val driftMsg = driftFailure.message.orEmpty()
        assertTrue("portal schema fingerprint mismatch" in driftMsg, driftMsg)
        assertTrue("sha256:" in driftMsg, driftMsg)

        // 3. Full contract execution through Portals.isolate with PortalGrantRoots + ReadFd + Blobs + DTOs + Exceptions.
        val grantDir = Files.createDirectory(tempDir.resolve("grants"), PosixPathTrust.privateDirectoryAttributes())
        val grantedFile = grantDir.resolve("secret.txt")
        Files.writeString(grantedFile, "granted-from-host-via-openat2")

        val workerPid: Long
        Portals
            .isolate(
                contract = FullNativeService::class.java,
                config =
                    PortalIsolateConfig
                        .builder()
                        .limits(PortalRuntimeLimits(workers = 1))
                        .grantRoots(PortalGrantRoots.of(PortalGrantRoot(PortalGrantRootId("grants"), grantDir)))
                        .nativeImage(spec)
                        .build(),
            ).use { portal ->
                val health = portal.warmUp()
                workerPid = health.workerPids.single()
                assertTrue(ProcessHandle.of(workerPid).map(ProcessHandle::isAlive).orElse(false))

                val svc = portal.service

                // Primitives, String, byte[], default method.
                assertEquals(42, svc.add(17, 25))
                assertEquals("native:mazewall", svc.echoText("mazewall"))
                assertArrayEquals(byteArrayOf(4, 3, 2, 1), svc.reverseBytes(byteArrayOf(1, 2, 3, 4)))
                assertEquals("v5-default", svc.defaultVersion())

                // Nested record DTOs, List/Set/Map/Optional, nullable fields, zero-reflection enum, closed sealed hierarchy.
                val tag1 = FullNativeService.Tag("k1", null)
                val tag2 = FullNativeService.Tag("k2", "present-note")
                val inputOutcome =
                    FullNativeService.RichOutcome(
                        "hello",
                        FullNativeService.Priority.URGENT,
                        listOf(tag1, tag2),
                        setOf("alpha", "beta"),
                        Optional.of(tag2),
                        mapOf(
                            FullNativeService.Priority.LOW to listOf(tag1),
                            FullNativeService.Priority.MEDIUM to listOf(tag2),
                        ),
                        null,
                    )
                val transformed = svc.transform(inputOutcome) as FullNativeService.RichOutcome
                assertEquals("native:hello", transformed.summary())
                assertEquals(FullNativeService.Priority.URGENT, transformed.priority())
                assertEquals(listOf(tag1, tag2), transformed.tags())
                assertEquals(setOf("alpha", "beta"), transformed.labels())
                assertEquals(Optional.of(tag2), transformed.primaryTag())
                assertEquals(listOf(tag1), transformed.byPriority()[FullNativeService.Priority.LOW])
                assertNull(transformed.score())

                // Closed sealed empty singleton variant.
                assertEquals(
                    FullNativeService.EmptyOutcome.INSTANCE,
                    svc.transform(FullNativeService.EmptyOutcome.INSTANCE),
                )

                // Capability.ReadFd via portal.openReadOnly + PortalGrantRoots.
                portal.openReadOnly(grantedFile).use { fd ->
                    assertEquals("granted-from-host-via-openat2", svc.readGrantedFile(fd))
                }

                // Inbound & outbound PortalBlob: inline (<= 256 KiB).
                val smallIn = ByteArray(4 * 1024) { idx -> (idx and 0xFF).toByte() }
                val expectedSmall = ByteArray(smallIn.size) { idx -> (smallIn[idx].toInt() xor 0x5A).toByte() }
                PortalBlob.fromBytes(smallIn).use { blobIn ->
                    svc.transformBlob(blobIn, 0x5A.toByte()).use { blobOut ->
                        assertArrayEquals(expectedSmall, blobOut.asInputStream().use { it.readAllBytes() })
                    }
                }

                // Inbound & outbound PortalBlob: 512 KiB sealed memfd (> 256 KiB BigBuffer threshold).
                val largeIn = ByteArray(512 * 1024) { idx -> ((idx * 31) and 0xFF).toByte() }
                val expectedLarge = ByteArray(largeIn.size) { idx -> (largeIn[idx].toInt() xor 0x3C).toByte() }
                PortalBlob.fromBytes(largeIn).use { blobIn ->
                    svc.transformBlob(blobIn, 0x3C.toByte()).use { blobOut ->
                        assertEquals(largeIn.size.toLong(), blobOut.sizeBytes)
                        assertArrayEquals(expectedLarge, blobOut.asInputStream().use { it.readAllBytes() })
                    }
                }

                // Declared checked exception subclass & baseclass reconstruction + undeclared -> PortalRemoteCallException.
                assertEquals("ok", svc.failChecked(0))
                val detailed =
                    assertThrows(FullNativeService.DetailedDomainException::class.java) {
                        svc.failChecked(1)
                    }
                assertEquals("detailed-failure", detailed.message)

                val base =
                    assertThrows(FullNativeService.DomainException::class.java) {
                        svc.failChecked(2)
                    }
                assertEquals(FullNativeService.DomainException::class.java, base.javaClass)
                assertEquals("base-failure", base.message)

                val undeclared =
                    assertThrows(PortalRemoteCallException::class.java) {
                        svc.failChecked(3)
                    }
                assertTrue("undeclared-failure" in undeclared.message.orEmpty(), undeclared.message)
            }

        assertFalse(
            ProcessHandle.of(workerPid).map(ProcessHandle::isAlive).orElse(false),
            "Native worker PID $workerPid remained alive after close()",
        )
    }

    private data class BuiltWorker(
        val binary: Path,
        val sha256: String,
    )

    private fun resolveOrBuildGeneratedWorker(tempDir: Path): BuiltWorker {
        val nativeImageBin = findGraalNativeImageExecutable()
        assumeTrue(nativeImageBin != null, "GraalVM native-image not available; skipping Path A generated native-image test")
        val gccBin = findExecutableOnPath("gcc")
        assumeTrue(gccBin != null, "gcc not available; skipping Path A generated native-image test")

        val runtimeCp = workerRuntimeClasspath()
        val pthreadSource = extractBundledPthreadEntry(tempDir, runtimeCp)
        val contractClassesDir =
            Path.of(
                FullNativeService::class.java
                    .protectionDomain
                    .codeSource
                    .location
                    .toURI(),
            )
        val processorLocation =
            Path.of(
                PortalNativeEntrypointProcessor::class.java
                    .protectionDomain
                    .codeSource
                    .location
                    .toURI(),
            )

        // Always run JSR-269 annotation processing first to verify generated code & include it in the cache key.
        val buildDir = Files.createTempDirectory(tempDir, "native-gen-build-")
        val implSource = nativeImplSource()
        val srcFile = buildDir.resolve("test/nativegen/FullNativeServiceImpl.java")
        Files.createDirectories(srcFile.parent)
        Files.writeString(srcFile, implSource)

        val classesDir = Files.createDirectory(buildDir.resolve("classes"))
        val genSrcDir = Files.createDirectory(buildDir.resolve("generated-src"))
        val compileCp = (runtimeCp + listOf(contractClassesDir, processorLocation)).joinToString(File.pathSeparator)
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac required" }
        compiler.getStandardFileManager(null, null, null).use { fm ->
            fm.setLocationFromPaths(StandardLocation.CLASS_OUTPUT, listOf(classesDir))
            fm.setLocationFromPaths(StandardLocation.SOURCE_OUTPUT, listOf(genSrcDir))
            val errors = java.io.StringWriter()
            val task =
                compiler.getTask(
                    errors,
                    fm,
                    null,
                    listOf("--release", "25", "-classpath", compileCp),
                    null,
                    fm.getJavaFileObjectsFromPaths(listOf(srcFile)),
                )
            task.setProcessors(listOf(PortalNativeEntrypointProcessor()))
            val ok = task.call()
            assertTrue(ok == true, "javac + PortalNativeEntrypointProcessor failed:\n$errors")
        }

        val generatedMainSource = genSrcDir.resolve("test/nativegen/FullNativeServiceNativeWorkerMain.java")
        assertTrue(Files.isRegularFile(generatedMainSource), "Missing generated entrypoint: $generatedMainSource")
        val generatedText = Files.readString(generatedMainSource)
        assertNotNull(generatedText)
        for (forbidden in listOf("Class.forName", "getMethod", "enumConstants", "enumValue(", "MethodHandles")) {
            assertFalse(forbidden in generatedText, "Generated native worker contains forbidden reflection token '$forbidden'")
        }

        val cacheKey = computeBuildCacheKey(generatedText, implSource, pthreadSource, runtimeCp, contractClassesDir)
        val cacheDir = ensureTrustedCacheDir()
        val cachedBinary = cacheDir.resolve("full-native-gen-worker-$cacheKey")
        val cachedSidecar = cacheDir.resolve("full-native-gen-worker-$cacheKey.sha256")
        if (Files.isRegularFile(cachedBinary, NOFOLLOW_LINKS) &&
            Files.isExecutable(cachedBinary) &&
            Files.isRegularFile(cachedSidecar, NOFOLLOW_LINKS)
        ) {
            return BuiltWorker(cachedBinary, computeSha256(cachedBinary))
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

        val builtBinary = buildDir.resolve("full-native-gen-worker")
        val imageCp = (runtimeCp + listOf(contractClassesDir, classesDir)).joinToString(File.pathSeparator)
        // ZERO reflect-config.json and ZERO --initialize-at-build-time!
        runProcess(
            listOf(
                nativeImageBin!!,
                "-Ob",
                "--enable-native-access=ALL-UNNAMED",
                "-H:+UnlockExperimentalVMOptions",
                "-H:-UseContainerSupport",
                "-H:NativeLinkerOption=$objFile",
                "-H:NativeLinkerOption=-Wl,--wrap=main",
                "-H:NativeLinkerOption=-Wl,-z,noexecstack",
                "-H:NativeLinkerOption=-lpthread",
                "-cp",
                imageCp,
                "-o",
                builtBinary.toString(),
                "test.nativegen.FullNativeServiceNativeWorkerMain",
            ),
            workDir = buildDir,
            timeoutSeconds = 300L,
        )

        val sha = computeSha256(builtBinary)
        val stagedBin = cacheDir.resolve("full-native-gen-worker-$cacheKey.tmp.${ProcessHandle.current().pid()}")
        Files.copy(builtBinary, stagedBin, StandardCopyOption.REPLACE_EXISTING)
        Files.setPosixFilePermissions(stagedBin, PosixFilePermissions.fromString("r-x------"))
        Files.move(stagedBin, cachedBinary, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)

        val stagedSidecar = cacheDir.resolve("full-native-gen-worker-$cacheKey.sha256.tmp.${ProcessHandle.current().pid()}")
        Files.writeString(stagedSidecar, "$sha  ${cachedBinary.fileName}\n")
        Files.setPosixFilePermissions(stagedSidecar, PosixPathTrust.READ_ONLY_OWNER_FILE_PERMISSIONS)
        Files.move(stagedSidecar, cachedSidecar, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)

        return BuiltWorker(cachedBinary, sha)
    }

    private fun nativeImplSource(): String =
        """
        package test.nativegen;

        import dev.mazewall.portal.Capability;
        import dev.mazewall.portal.PortalBlob;
        import dev.mazewall.portal.processor.PortalNativeEntrypoint;
        import java.io.IOException;
        import java.nio.charset.StandardCharsets;

        @PortalNativeEntrypoint(contract = FullNativeService.class)
        public final class FullNativeServiceImpl implements FullNativeService {
            public FullNativeServiceImpl() {}

            @Override
            public int add(int a, int b) {
                return a + b;
            }

            @Override
            public String echoText(String input) {
                return "native:" + input;
            }

            @Override
            public byte[] reverseBytes(byte[] data) {
                byte[] out = new byte[data.length];
                for (int i = 0; i < data.length; i++) {
                    out[i] = data[data.length - 1 - i];
                }
                return out;
            }

            @Override
            public Outcome transform(Outcome input) {
                if (input instanceof RichOutcome rich) {
                    return new RichOutcome(
                            "native:" + rich.summary(),
                            rich.priority(),
                            rich.tags(),
                            rich.labels(),
                            rich.primaryTag(),
                            rich.byPriority(),
                            rich.score());
                }
                return input;
            }

            @Override
            public String readGrantedFile(Capability.ReadFd input) {
                try (var stream = input.asInputStream()) {
                    return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
                } catch (IOException ioe) {
                    throw new RuntimeException(ioe);
                }
            }

            @Override
            public PortalBlob transformBlob(PortalBlob input, byte xorMask) {
                try (var stream = input.asInputStream()) {
                    byte[] raw = stream.readAllBytes();
                    byte[] out = new byte[raw.length];
                    for (int i = 0; i < raw.length; i++) {
                        out[i] = (byte) (raw[i] ^ xorMask);
                    }
                    return PortalBlob.fromBytes(out);
                } catch (IOException ioe) {
                    throw new RuntimeException(ioe);
                }
            }

            @Override
            public String failChecked(int mode) throws DomainException, DetailedDomainException {
                if (mode == 1) {
                    throw new DetailedDomainException("detailed-failure");
                }
                if (mode == 2) {
                    throw new DomainException("base-failure");
                }
                if (mode == 3) {
                    throw new IllegalStateException("undeclared-failure");
                }
                return "ok";
            }
        }
        """.trimIndent()

    private fun ensureTrustedCacheDir(): Path {
        val base = System.getenv("XDG_RUNTIME_DIR")?.takeIf { it.isNotBlank() }?.let(Path::of) ?: Path.of("/tmp")
        val dir = base.resolve("mazewall-native-gen-worker-test-${PosixPathTrust.currentUid()}")
        if (!Files.exists(dir, NOFOLLOW_LINKS)) {
            Files.createDirectory(dir, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        } else {
            Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"))
        }
        return dir.toRealPath(NOFOLLOW_LINKS)
    }

    private fun computeBuildCacheKey(
        generatedText: String,
        implSource: String,
        pthreadSource: Path,
        runtimeCp: List<Path>,
        contractClassesDir: Path,
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(generatedText.toByteArray(Charsets.UTF_8))
        digest.update(implSource.toByteArray(Charsets.UTF_8))
        digest.update(Files.readAllBytes(pthreadSource))
        val contractClass = contractClassesDir.resolve("test/nativegen/FullNativeService.class")
        if (Files.isRegularFile(contractClass)) {
            digest.update(Files.readAllBytes(contractClass))
        }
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
        val logFile = Files.createTempFile(workDir, "native-gen-build-", ".log")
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
