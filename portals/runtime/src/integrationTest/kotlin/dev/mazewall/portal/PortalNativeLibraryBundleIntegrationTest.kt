package dev.mazewall.portal

import com.example.mazewall.api.NativeMathService
import com.example.mazewall.api.PathBDxService
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.use
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.subprocess.ElfDynamicDependencyParser
import dev.mazewall.portal.internal.PortalNativeImageAttestation
import dev.mazewall.portal.internal.PortalNativeLibraryBundle
import dev.mazewall.portal.spi.PortalWorkerLaunchSecurity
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

    @Test
    fun `Path B worker resolves sibling DT_NEEDED via broker LD_LIBRARY_PATH, multi-adapters, additionalJdkModules, TCCL, and strict jvmArgs`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
        val gcc = findExecutable("gcc")
        assumeTrue(gcc != null, "gcc not installed on host")

        val innerSo = compileInnerSharedLibrary(checkNotNull(gcc), tempDir)
        val outerSo = compileOuterSharedLibrary(gcc, tempDir, innerSo)
        val innerDeps = ElfDynamicDependencyParser.parse(innerSo)
        val outerDeps = ElfDynamicDependencyParser.parse(outerSo)
        assertTrue("libmw_inner.so" in outerDeps.needed, "outer .so must declare DT_NEEDED on libmw_inner.so: ${outerDeps.needed}")

        val innerSha = PortalNativeImageAttestation.computeSha256(innerSo)
        val outerSha = PortalNativeImageAttestation.computeSha256(outerSo)

        val outerAdapterName = "com.example.mazewall.outeradapter"
        val extraAdapterName = "com.example.mazewall.extraadapter"
        val outerAdapterJar = compileSymbolLookupAdapterModule(tempDir, outerAdapterName, "OuterNativeAdapter", "libmw_outer.so", "mw_mul2_add", 2)
        val extraAdapterJar = compileSymbolLookupAdapterModule(tempDir, extraAdapterName, "ExtraNativeAdapter", "libmw_inner.so", "mw_mul2", 1)
        val outerAdapterSha = PortalNativeImageAttestation.computeSha256(outerAdapterJar)
        val extraAdapterSha = PortalNativeImageAttestation.computeSha256(extraAdapterJar)
        val guestJar = compilePathBDxGuestJar(tempDir, outerAdapterJar, extraAdapterJar)

        val nativeSpec =
            PortalNativeLibrarySpec
                .builder(outerAdapterName, outerAdapterJar, outerAdapterSha)
                .addAdapterModule(extraAdapterName, extraAdapterJar, extraAdapterSha)
                .addLibrary(PortalNativeLibraryArtifact("libmw_inner.so", innerSo, innerSha))
                .addLibrary(PortalNativeLibraryArtifact("libmw_outer.so", outerSo, outerSha))
                .allowedDependencies(innerDeps.needed + outerDeps.needed)
                .build()

        val config =
            PortalIsolateConfig
                .builder()
                .workerClasspath(listOf(guestJar))
                .nativeLibrary(nativeSpec)
                .additionalJdkModules(setOf("java.sql", "java.xml"))
                .launchProfile(PortalLaunchProfile.strict().withJvmArgs(listOf("-Dmazewall.pathb.flag=verified")))
                .build()

        Portals.isolate(PathBDxService::class.java, "com.example.mazewall.guest.PathBDxServiceImpl", config).use { portal ->
            portal.warmUp()
            // outer: (10 * 2) + 7 = 27; extra: (5 * 2) = 10 -> 37
            assertEquals(37, portal.service.chainedMultiplyAdd(10, 7))
            assertEquals("java.sql|java.xml|tccl-spi-ok|verified", portal.service.verifyJdkModulesTcclAndJvmArgs())
        }
    }

    private fun compileInnerSharedLibrary(
        gcc: Path,
        tempDir: Path,
    ): Path {
        val cFile = tempDir.resolve("mw_inner.c")
        val soFile = tempDir.resolve("libmw_inner.so")
        Files.writeString(
            cFile,
            """
            #include <stdint.h>
            int32_t mw_mul2(int32_t x) {
                return x * 2;
            }
            """.trimIndent(),
        )
        runGcc(gcc, "-shared", "-fPIC", "-O2", "-Wl,-soname,libmw_inner.so", "-o", soFile.toString(), cFile.toString())
        Files.setPosixFilePermissions(soFile, EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_EXECUTE))
        return soFile
    }

    private fun compileOuterSharedLibrary(
        gcc: Path,
        tempDir: Path,
        innerSo: Path,
    ): Path {
        val cFile = tempDir.resolve("mw_outer.c")
        val soFile = tempDir.resolve("libmw_outer.so")
        Files.writeString(
            cFile,
            """
            #include <stdint.h>
            extern int32_t mw_mul2(int32_t x);
            int32_t mw_mul2_add(int32_t a, int32_t b) {
                return mw_mul2(a) + b;
            }
            """.trimIndent(),
        )
        runGcc(
            gcc,
            "-shared",
            "-fPIC",
            "-O2",
            "-Wl,-soname,libmw_outer.so",
            "-Wl,--no-as-needed",
            "-o",
            soFile.toString(),
            cFile.toString(),
            "-L${innerSo.parent}",
            "-lmw_inner",
        )
        Files.setPosixFilePermissions(soFile, EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_EXECUTE))
        return soFile
    }

    private fun runGcc(
        gcc: Path,
        vararg args: String,
    ) {
        val proc = ProcessBuilder(listOf(gcc.toString()) + args).redirectErrorStream(true).start()
        val output = proc.inputStream.bufferedReader().readText()
        assertTrue(proc.waitFor(30, TimeUnit.SECONDS), "gcc timed out")
        assertEquals(0, proc.exitValue(), "gcc failed: $output")
    }

    private fun compileSymbolLookupAdapterModule(
        tempDir: Path,
        moduleName: String,
        className: String,
        libFileName: String,
        symbolName: String,
        arity: Int,
    ): Path {
        val pkg = moduleName
        val pkgPath = pkg.replace('.', '/')
        val srcDir = Files.createDirectories(tempDir.resolve("src-$className"))
        val pkgDir = Files.createDirectories(srcDir.resolve(pkgPath))
        val outDir = Files.createDirectories(tempDir.resolve("out-$className"))
        val moduleInfo = srcDir.resolve("module-info.java")
        Files.writeString(moduleInfo, "module $moduleName {\n    exports $pkg;\n}\n")
        val descriptor =
            if (arity == 2) {
                "FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT)"
            } else {
                "FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT)"
            }
        val methodDecl =
            if (arity == 2) {
                "public static int invoke(int a, int b) { try { return (int) HANDLE.invokeExact(a, b); } catch (Throwable t) { throw new RuntimeException(t); } }"
            } else {
                "public static int invoke(int a) { try { return (int) HANDLE.invokeExact(a); } catch (Throwable t) { throw new RuntimeException(t); } }"
            }
        val javaFile = pkgDir.resolve("$className.java")
        Files.writeString(
            javaFile,
            """
            package $pkg;

            import java.lang.foreign.Arena;
            import java.lang.foreign.FunctionDescriptor;
            import java.lang.foreign.Linker;
            import java.lang.foreign.SymbolLookup;
            import java.lang.foreign.ValueLayout;
            import java.lang.invoke.MethodHandle;

            public final class $className {
                private static final MethodHandle HANDLE;
                static {
                    var lookup = SymbolLookup.libraryLookup("$libFileName", Arena.global());
                    HANDLE = Linker.nativeLinker().downcallHandle(lookup.findOrThrow("$symbolName"), $descriptor);
                }

                private $className() {}

                $methodDecl
            }
            """.trimIndent(),
        )
        val javac = checkNotNull(ToolProvider.getSystemJavaCompiler())
        assertEquals(0, javac.run(null, null, null, "-d", outDir.toString(), moduleInfo.toString(), javaFile.toString()))
        val jarPath = tempDir.resolve("$className.jar")
        packDirAsJar(outDir, jarPath)
        Files.setPosixFilePermissions(jarPath, EnumSet.of(PosixFilePermission.OWNER_READ))
        return jarPath
    }

    private fun compilePathBDxGuestJar(
        tempDir: Path,
        outerAdapterJar: Path,
        extraAdapterJar: Path,
    ): Path {
        val srcDir = Files.createDirectories(tempDir.resolve("dx-guest-src/com/example/mazewall/guest"))
        val outDir = Files.createDirectories(tempDir.resolve("dx-guest-out"))
        val spiInterface = srcDir.resolve("GuestSpi.java")
        Files.writeString(
            spiInterface,
            """
            package com.example.mazewall.guest;
            public interface GuestSpi {
                String tag();
            }
            """.trimIndent(),
        )
        val spiImpl = srcDir.resolve("GuestSpiImpl.java")
        Files.writeString(
            spiImpl,
            """
            package com.example.mazewall.guest;
            public final class GuestSpiImpl implements GuestSpi {
                public GuestSpiImpl() {}
                @Override public String tag() { return "tccl-spi-ok"; }
            }
            """.trimIndent(),
        )
        val implJava = srcDir.resolve("PathBDxServiceImpl.java")
        Files.writeString(
            implJava,
            """
            package com.example.mazewall.guest;

            import com.example.mazewall.extraadapter.ExtraNativeAdapter;
            import com.example.mazewall.outeradapter.OuterNativeAdapter;
            import java.sql.DriverManager;
            import java.util.ServiceLoader;
            import javax.xml.parsers.DocumentBuilderFactory;

            public final class PathBDxServiceImpl implements com.example.mazewall.api.PathBDxService {
                public PathBDxServiceImpl() {}

                @Override
                public int chainedMultiplyAdd(int a, int b) {
                    return OuterNativeAdapter.invoke(a, b) + ExtraNativeAdapter.invoke(5);
                }

                @Override
                public String verifyJdkModulesTcclAndJvmArgs() {
                    String sqlMod = DriverManager.class.getModule().getName();
                    String xmlMod = DocumentBuilderFactory.newInstance().getClass().getModule().getName();
                    String spiTag = ServiceLoader.load(GuestSpi.class).findFirst().map(GuestSpi::tag).orElse("missing");
                    String flag = System.getProperty("mazewall.pathb.flag", "unset");
                    return sqlMod + "|" + xmlMod + "|" + spiTag + "|" + flag;
                }
            }
            """.trimIndent(),
        )
        val javac = checkNotNull(ToolProvider.getSystemJavaCompiler())
        val cp =
            listOf(System.getProperty("java.class.path"), outerAdapterJar.toString(), extraAdapterJar.toString())
                .joinToString(java.io.File.pathSeparator)
        val rc =
            javac.run(
                null,
                null,
                null,
                "-cp",
                cp,
                "-d",
                outDir.toString(),
                spiInterface.toString(),
                spiImpl.toString(),
                implJava.toString(),
            )
        assertEquals(0, rc, "javac failed compiling PathBDxServiceImpl")
        val spiFile = outDir.resolve("META-INF/services/com.example.mazewall.guest.GuestSpi")
        Files.createDirectories(spiFile.parent)
        Files.writeString(spiFile, "com.example.mazewall.guest.GuestSpiImpl\n")
        val jarPath = tempDir.resolve("pathb-dx-guest.jar")
        packDirAsJar(outDir, jarPath)
        Files.setPosixFilePermissions(jarPath, EnumSet.of(PosixFilePermission.OWNER_READ))
        return jarPath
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
