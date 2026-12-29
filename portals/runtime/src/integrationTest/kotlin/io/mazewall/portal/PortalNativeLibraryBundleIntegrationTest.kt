package io.mazewall.portal

import com.example.mazewall.api.NativeMathService
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readLong
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.use
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.subprocess.ElfDynamicDependencyParser
import io.mazewall.portal.internal.PortalNativeImageAttestation
import io.mazewall.portal.internal.PortalNativeLibraryBundle
import io.mazewall.portal.spi.PortalWorkerLaunchSecurity
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions
import java.util.EnumSet
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PortalNativeLibraryBundleIntegrationTest {
    @Test
    fun `confined HotSpot worker invokes pinned native so through named JPMS adapter and fails closed on forbidden ops`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
        val gcc = findExecutable("gcc")
        assumeTrue(gcc != null, "gcc not installed on host")

        val soFile = compileTestSharedLibrary(checkNotNull(gcc), tempDir)
        val elfDeps = ElfDynamicDependencyParser.parse(soFile)
        val soSha = PortalNativeImageAttestation.computeSha256(soFile)
        val adapterModuleName = "com.example.mazewall.testadapter"
        val adapterJar = compileAdapterModule(tempDir, adapterModuleName)
        val adapterSha = PortalNativeImageAttestation.computeSha256(adapterJar)
        val guestJar = compileGuestServiceJar(tempDir, adapterJar)

        val nativeSpec =
            PortalNativeLibrarySpec
                .builder(adapterModuleName, adapterJar, adapterSha)
                .addLibrary(PortalNativeLibraryArtifact("libmazewall_test_math.so", soFile, soSha))
                .allowedDependencies(elfDeps.needed)
                .build()

        // (a) Confined execution via Portals.isolate with broker-pinned 0500 .so dir + named adapter module
        val config =
            PortalIsolateConfig
                .builder()
                .workerClasspath(listOf(guestJar))
                .nativeLibrary(nativeSpec)
                .build()

        Portals.isolate(NativeMathService::class.java, "com.example.mazewall.guest.NativeMathServiceImpl", config).use { portal ->
            portal.warmUp()
            assertEquals(42, portal.service.add(19, 23))
            assertEquals("DENIED", portal.service.probeForbiddenRead())
            assertEquals("DENIED", portal.service.probeForbiddenSocket())
        }

        // (b1) Fail-closed rejection of tampered SHA-256
        val badShaSpec =
            PortalNativeLibrarySpec
                .builder(adapterModuleName, adapterJar, adapterSha)
                .addLibrary(PortalNativeLibraryArtifact("libmazewall_test_math.so", soFile, "0".repeat(64)))
                .allowedDependencies(elfDeps.needed)
                .build()
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyAndStage(badShaSpec)
        }

        // (b2) Fail-closed rejection of unlisted DT_NEEDED library
        val emptyAllowlistSpec =
            PortalNativeLibrarySpec
                .builder(adapterModuleName, adapterJar, adapterSha)
                .addLibrary(PortalNativeLibraryArtifact("libmazewall_test_math.so", soFile, soSha))
                .allowedDependencies(emptySet())
                .build()
        if (elfDeps.needed.isNotEmpty()) {
            assertFailsWith<IllegalArgumentException> {
                PortalNativeLibraryBundle.verifyAndStage(emptyAllowlistSpec)
            }
        }

        // (b3) Fail-closed rejection of writable staging directory
        val writableDir = Files.createDirectory(tempDir.resolve("writable-stage"))
        Files.setPosixFilePermissions(
            writableDir,
            EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE),
        )
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyPinnedStagingDir(writableDir)
        }

        // (b4) Fail-closed rejection of ALL-UNNAMED native access
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibrarySpec
                .builder("ALL-UNNAMED", adapterJar, adapterSha)
                .addLibrary(PortalNativeLibraryArtifact("libmazewall_test_math.so", soFile, soSha))
                .allowedDependencies(elfDeps.needed)
                .build()
        }
        assertFailsWith<IllegalArgumentException> {
            PortalWorkerLaunchSecurity.validateWorkerJvmArgs(listOf("--enable-native-access=ALL-UNNAMED"))
        }
    }

    @Test
    fun `staged native library directory is sealed 0500 and deleted cleanly`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
        val gcc = findExecutable("gcc")
        assumeTrue(gcc != null, "gcc not installed on host")

        val soFile = compileTestSharedLibrary(checkNotNull(gcc), tempDir)
        val elfDeps = ElfDynamicDependencyParser.parse(soFile)
        val soSha = PortalNativeImageAttestation.computeSha256(soFile)
        val adapterModuleName = "com.example.mazewall.testadapter"
        val adapterJar = compileAdapterModule(tempDir, adapterModuleName)
        val adapterSha = PortalNativeImageAttestation.computeSha256(adapterJar)

        val spec =
            PortalNativeLibrarySpec
                .builder(adapterModuleName, adapterJar, adapterSha)
                .addLibrary(PortalNativeLibraryArtifact("libmazewall_test_math.so", soFile, soSha))
                .allowedDependencies(elfDeps.needed)
                .build()

        val staged = PortalNativeLibraryBundle.verifyAndStage(spec)
        try {
            PortalNativeLibraryBundle.verifyPinnedStagingDir(staged.stagingDir)
            assertEquals(1, staged.stagedLibraries.size)
            val stagedSo = staged.stagedLibraries.keys.single()
            assertEquals(staged.stagingDir, stagedSo.parent)
            assertTrue(Files.isRegularFile(stagedSo))
            assertEquals(
                EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_EXECUTE),
                Files.getPosixFilePermissions(stagedSo),
            )
            assertEquals(soSha, PortalNativeImageAttestation.computeSha256(stagedSo))

            val stagedAdapter = staged.adapterModule.jarPath
            assertEquals(staged.stagingDir, stagedAdapter.parent)
            assertEquals("adapter.jar", stagedAdapter.fileName.toString())
            assertTrue(Files.isRegularFile(stagedAdapter))
            assertEquals(
                EnumSet.of(PosixFilePermission.OWNER_READ),
                Files.getPosixFilePermissions(stagedAdapter),
            )
            assertEquals(adapterSha, PortalNativeImageAttestation.computeSha256(stagedAdapter))

            // Deleting original source files after verifyAndStage must not affect sealed staged copies.
            Files.delete(soFile)
            Files.delete(adapterJar)
            assertEquals(soSha, PortalNativeImageAttestation.computeSha256(stagedSo))
            assertEquals(adapterSha, PortalNativeImageAttestation.computeSha256(stagedAdapter))
        } finally {
            PortalNativeLibraryBundle.deleteStagedDir(staged.stagingDir)
        }
        assertFalse(Files.exists(staged.stagingDir))
    }

    @Test
    fun `combining PortalNativeLibrarySpec with EphemeralDir on exec-capable scratch mount fails closed before worker spawn`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
        val gcc = findExecutable("gcc")
        assumeTrue(gcc != null, "gcc not installed on host")

        val scratchParent =
            Files.createDirectory(
                tempDir.resolve("exec-scratch-parent"),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")),
            )
        val scratchParentExecCapable =
            NativeArena.ofConfined().use { arena ->
                val fd =
                    LinuxNative.fileSystem
                        .open(
                            arena.allocateFrom(scratchParent.toAbsolutePath().toString()),
                            OpenFlags(
                                NativeConstants.O_RDONLY or
                                    NativeConstants.O_DIRECTORY or
                                    NativeConstants.O_NOFOLLOW or
                                    NativeConstants.O_CLOEXEC,
                            ),
                        ).getFdOrThrow("open(scratchParent)")
                fd.use(LinuxNative.fileSystem) { openFd ->
                    val buf = arena.allocate(Layouts.STATVFS)
                    LinuxNative.fileSystem.fstatvfs(openFd, buf).getOrThrow("fstatvfs(scratchParent)")
                    (buf.readLong(Layouts.STATVFS_FLAG_OFFSET) and NativeConstants.ST_NOEXEC) == 0L
                }
            }
        assumeTrue(scratchParentExecCapable, "test temp filesystem is already mounted noexec")

        val soFile = compileTestSharedLibrary(checkNotNull(gcc), tempDir)
        val elfDeps = ElfDynamicDependencyParser.parse(soFile)
        val soSha = PortalNativeImageAttestation.computeSha256(soFile)
        val adapterModuleName = "com.example.mazewall.testadapter"
        val adapterJar = compileAdapterModule(tempDir, adapterModuleName)
        val adapterSha = PortalNativeImageAttestation.computeSha256(adapterJar)
        val guestJar = compileGuestServiceJar(tempDir, adapterJar)

        val nativeSpec =
            PortalNativeLibrarySpec
                .builder(adapterModuleName, adapterJar, adapterSha)
                .addLibrary(PortalNativeLibraryArtifact("libmazewall_test_math.so", soFile, soSha))
                .allowedDependencies(elfDeps.needed)
                .build()

        val config =
            PortalIsolateConfig
                .builder()
                .workerClasspath(listOf(guestJar))
                .nativeLibrary(nativeSpec)
                .scratch(PortalScratchPolicy.EphemeralDir(parentDirectory = scratchParent))
                .build()

        val failure =
            assertFailsWith<PortalIsolationException> {
                Portals.isolate(NativeMathService::class.java, "com.example.mazewall.guest.NativeMathServiceImpl", config).use { portal ->
                    portal.warmUp()
                }
            }
        val msg = failure.message.orEmpty()
        assertTrue("ST_NOEXEC" in msg && "noexec" in msg, msg)
        assertTrue("LANDLOCK_ACCESS_FS_EXECUTE" in msg, msg)
        assertTrue("PortalScratchPolicy.Disabled" in msg, msg)
        assertTrue("PortalNativeImageSpec" in msg, msg)
        assertTrue(
            Files.list(scratchParent).use { it.toList().isEmpty() },
            "created scratch directory must be cleaned up after ST_NOEXEC rejection",
        )
    }

    private fun compileTestSharedLibrary(
        gcc: Path,
        tempDir: Path,
    ): Path {
        val cFile = tempDir.resolve("mazewall_test_math.c")
        val soFile = tempDir.resolve("libmazewall_test_math.so")
        Files.writeString(
            cFile,
            """
            #include <stdint.h>
            int32_t mw_add(int32_t a, int32_t b) {
                return a + b;
            }
            """.trimIndent(),
        )
        val proc =
            ProcessBuilder(
                gcc.toString(),
                "-shared",
                "-fPIC",
                "-O2",
                "-o",
                soFile.toString(),
                cFile.toString(),
            ).redirectErrorStream(true).start()
        val output = proc.inputStream.bufferedReader().readText()
        assertTrue(proc.waitFor(30, TimeUnit.SECONDS), "gcc timed out")
        assertEquals(0, proc.exitValue(), "gcc failed: $output")
        Files.setPosixFilePermissions(soFile, EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_EXECUTE))
        return soFile
    }

    private fun compileAdapterModule(
        tempDir: Path,
        moduleName: String,
    ): Path {
        val srcDir = Files.createDirectories(tempDir.resolve("adapter-src"))
        val pkgDir = Files.createDirectories(srcDir.resolve("com/example/mazewall/testadapter"))
        val outDir = Files.createDirectories(tempDir.resolve("adapter-out"))
        val moduleInfo = srcDir.resolve("module-info.java")
        Files.writeString(
            moduleInfo,
            """
            module $moduleName {
                exports com.example.mazewall.testadapter;
            }
            """.trimIndent(),
        )
        val adapterJava = pkgDir.resolve("NativeMathAdapter.java")
        Files.writeString(
            adapterJava,
            """
            package com.example.mazewall.testadapter;

            import java.lang.foreign.FunctionDescriptor;
            import java.lang.foreign.Linker;
            import java.lang.foreign.SymbolLookup;
            import java.lang.foreign.ValueLayout;
            import java.lang.invoke.MethodHandle;

            public final class NativeMathAdapter {
                private static final MethodHandle MW_ADD;
                static {
                    System.loadLibrary("mazewall_test_math");
                    var lookup = SymbolLookup.loaderLookup();
                    var symbol = lookup.findOrThrow("mw_add");
                    MW_ADD = Linker.nativeLinker().downcallHandle(
                        symbol,
                        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT)
                    );
                }

                private NativeMathAdapter() {}

                public static int add(int a, int b) {
                    try {
                        return (int) MW_ADD.invokeExact(a, b);
                    } catch (Throwable t) {
                        throw new RuntimeException("FFM mw_add failed", t);
                    }
                }
            }
            """.trimIndent(),
        )
        val javac = checkNotNull(ToolProvider.getSystemJavaCompiler())
        val rc = javac.run(null, null, null, "-d", outDir.toString(), moduleInfo.toString(), adapterJava.toString())
        assertEquals(0, rc, "javac failed compiling adapter module")
        val jarPath = tempDir.resolve("test-adapter.jar")
        packDirAsJar(outDir, jarPath)
        Files.setPosixFilePermissions(jarPath, EnumSet.of(PosixFilePermission.OWNER_READ))
        return jarPath
    }

    private fun compileGuestServiceJar(
        tempDir: Path,
        adapterJar: Path,
    ): Path {
        val srcDir = Files.createDirectories(tempDir.resolve("guest-src/com/example/mazewall/guest"))
        val outDir = Files.createDirectories(tempDir.resolve("guest-out"))
        val implJava = srcDir.resolve("NativeMathServiceImpl.java")
        Files.writeString(
            implJava,
            """
            package com.example.mazewall.guest;

            import com.example.mazewall.testadapter.NativeMathAdapter;
            import java.io.IOException;
            import java.net.Socket;
            import java.nio.file.Files;
            import java.nio.file.Path;

            public final class NativeMathServiceImpl implements com.example.mazewall.api.NativeMathService {
                public NativeMathServiceImpl() {}

                @Override
                public int add(int a, int b) {
                    return NativeMathAdapter.add(a, b);
                }

                @Override
                public String probeForbiddenRead() {
                    try {
                        Files.readAllBytes(Path.of("/etc/passwd"));
                        return "ALLOWED";
                    } catch (Exception e) {
                        return "DENIED";
                    }
                }

                @Override
                public String probeForbiddenSocket() {
                    try (Socket s = new Socket("127.0.0.1", 80)) {
                        return "ALLOWED";
                    } catch (Throwable e) {
                        // Seccomp EPERM on socket(2) can surface as ExceptionInInitializerError during java.net class init.
                        return "DENIED";
                    }
                }
            }
            """.trimIndent(),
        )
        val javac = checkNotNull(ToolProvider.getSystemJavaCompiler())
        val cp = System.getProperty("java.class.path") + java.io.File.pathSeparator + adapterJar.toString()
        val rc = javac.run(null, null, null, "-cp", cp, "-d", outDir.toString(), implJava.toString())
        assertEquals(0, rc, "javac failed compiling guest service")
        val jarPath = tempDir.resolve("test-guest-service.jar")
        packDirAsJar(outDir, jarPath)
        Files.setPosixFilePermissions(jarPath, EnumSet.of(PosixFilePermission.OWNER_READ))
        return jarPath
    }

    private fun packDirAsJar(
        rootDir: Path,
        jarPath: Path,
    ) {
        val manifest = Manifest().apply { mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0" }
        JarOutputStream(Files.newOutputStream(jarPath), manifest).use { jos ->
            Files.walk(rootDir).use { stream ->
                stream
                    .filter { Files.isRegularFile(it) }
                    .sorted()
                    .forEach { file ->
                        val rel = rootDir.relativize(file).toString().replace('\\', '/')
                        jos.putNextEntry(JarEntry(rel))
                        jos.write(Files.readAllBytes(file))
                        jos.closeEntry()
                    }
            }
        }
    }

    private fun findExecutable(name: String): Path? {
        val pathEnv = System.getenv("PATH") ?: return null
        return pathEnv
            .split(java.io.File.pathSeparatorChar)
            .asSequence()
            .filter(String::isNotBlank)
            .map { Path.of(it, name) }
            .firstOrNull { Files.isExecutable(it) }
    }
}
