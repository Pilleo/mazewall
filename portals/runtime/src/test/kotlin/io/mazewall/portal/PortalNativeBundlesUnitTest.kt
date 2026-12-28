package io.mazewall.portal

import io.mazewall.platform.subprocess.ElfDynamicDependencyParser
import io.mazewall.portal.internal.PortalNativeImageAttestation
import io.mazewall.portal.internal.PortalNativeLibraryBundle
import io.mazewall.portal.internal.PortalWorkerModulePath
import io.mazewall.portal.internal.VerifiedAdapterModule
import io.mazewall.portal.internal.WorkerClasspathSplit
import io.mazewall.portal.spi.FileIdentity
import io.mazewall.portal.spi.PortalWorkerLaunchSecurity
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.time.Duration
import java.util.EnumSet
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PortalNativeBundlesUnitTest {
    private val validSha = "a".repeat(64)

    @Test
    fun `PortalNativeImageSpec validates paths, digests, and timeouts`(
        @TempDir tempDir: Path,
    ) {
        val bin = tempDir.resolve("portal-native-worker")
        val spec =
            PortalNativeImageSpec
                .builder(bin, validSha.uppercase())
                .isolatePerCall(true)
                .idleTimeout(Duration.ofSeconds(15))
                .build()
        assertEquals(validSha, spec.normalizedSha256)
        assertTrue(spec.isolatePerCall)

        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageSpec(Path.of("relative/worker"), validSha)
        }
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageSpec(bin, "not-a-sha256")
        }
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageSpec(bin, validSha, idleTimeout = Duration.ZERO)
        }

        val cmd =
            PortalNativeImageAttestation.buildCommand(
                binaryPath = bin,
                spec = spec,
                limits = PortalRuntimeLimits(),
                landlockCanary = tempDir.resolve("canary"),
                allowScratchWrites = true,
            )
        assertEquals(bin.toString(), cmd[0])
        assertTrue(cmd.containsAll(listOf("--inherited-fd", "3", "--allow-scratch-writes", "--isolate-per-call")))
        assertTrue(cmd.containsAll(listOf("--idle-timeout-ms", "15000")))
        assertTrue(cmd.contains("--landlock-canary"))
    }

    @Test
    fun `PortalNativeLibrarySpec rejects ALL-UNNAMED, reserved modules, traversal, and combining with Path A`(
        @TempDir tempDir: Path,
    ) {
        val so = tempDir.resolve("libdemo.so")
        val jar = tempDir.resolve("adapter.jar")
        val lib = PortalNativeLibraryArtifact("libdemo.so", so, validSha)

        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryArtifact("../libdemo.so", so, validSha)
        }
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryArtifact("notlib.jar", so, validSha)
        }
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibrarySpec.builder("ALL-UNNAMED", jar, validSha).addLibrary(lib).build()
        }
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibrarySpec.builder("io.mazewall.enforcer", jar, validSha).addLibrary(lib).build()
        }
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibrarySpec.builder("com.example.adapter", jar, validSha).build()
        }

        val libSpec =
            PortalNativeLibrarySpec
                .builder("com.example.adapter", jar, validSha)
                .addLibrary(lib)
                .allowedDependencies(setOf("libc.so.6"))
                .build()
        val imgSpec = PortalNativeImageSpec(tempDir.resolve("native-worker"), validSha)
        assertFailsWith<IllegalArgumentException> {
            PortalIsolateConfig
                .builder()
                .nativeImage(imgSpec)
                .nativeLibrary(libSpec)
                .build()
        }
    }

    @Test
    fun `PortalWorkerLaunchSecurity unconditionally refuses caller native access flags and library path`() {
        assertFailsWith<IllegalArgumentException> {
            PortalWorkerLaunchSecurity.validateWorkerJvmArgs(listOf("--enable-native-access=ALL-UNNAMED"))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalWorkerLaunchSecurity.validateWorkerJvmArgs(listOf("--enable-native-access=com.example.adapter"))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalWorkerLaunchSecurity.validateWorkerJvmArgs(listOf("-Djava.library.path=/tmp/libs"))
        }
    }

    @Test
    fun `PortalWorkerModulePath appends only verified adapter module and never ALL-UNNAMED`(
        @TempDir tempDir: Path,
    ) {
        val m1 = tempDir.resolve("platform.jar")
        val adapterJar = tempDir.resolve("adapter.jar")
        val split = WorkerClasspathSplit(modulePath = listOf(m1), guestClasspath = listOf(tempDir.resolve("guest.jar")))
        val adapter = VerifiedAdapterModule("com.example.adapter", adapterJar, validSha, FileIdentity(1L, 2L))

        val spec =
            PortalWorkerModulePath.childSpec(
                mainArgs = listOf("arg"),
                maxHeap = "64m",
                classpath = "",
                moduleSplit = split,
                extraJvmArgs = emptyList(),
                nativeAdapterModule = adapter,
            )
        assertEquals(listOf(m1, adapterJar), spec.modulePath)
        assertEquals(listOf("io.mazewall.platform", "io.mazewall.enforcer", "com.example.adapter"), spec.nativeAccessModules)
        assertFalse("ALL-UNNAMED" in spec.nativeAccessModules)

        assertFailsWith<IllegalArgumentException> {
            PortalWorkerModulePath.childSpec(
                mainArgs = listOf("arg"),
                maxHeap = "64m",
                classpath = "",
                moduleSplit = split,
                extraJvmArgs = emptyList(),
                nativeAdapterModule = adapter.copy(moduleName = "ALL-UNNAMED"),
            )
        }
    }

    @Test
    fun `verifyExplicitModuleDescriptor rejects missing, automatic, open, and mismatched modules`(
        @TempDir tempDir: Path,
    ) {
        val plainJar = tempDir.resolve("plain.jar")
        writeMinimalJar(plainJar, automaticModuleName = "com.example.adapter")
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyExplicitModuleDescriptor(plainJar, "com.example.adapter")
        }

        val openJar = compileAdapterModuleJar(tempDir, "com.example.openmod", isOpen = true)
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyExplicitModuleDescriptor(openJar, "com.example.openmod")
        }

        val validJar = compileAdapterModuleJar(tempDir, "com.example.goodmod", isOpen = false)
        PortalNativeLibraryBundle.verifyExplicitModuleDescriptor(validJar, "com.example.goodmod")
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyExplicitModuleDescriptor(validJar, "com.example.othermod")
        }
    }

    @Test
    fun `verifyPinnedStagingDir rejects writable 0700 directory`(
        @TempDir tempDir: Path,
    ) {
        val writable = Files.createDirectory(tempDir.resolve("writable"))
        Files.setPosixFilePermissions(
            writable,
            EnumSet.of(
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE,
                PosixFilePermission.OWNER_EXECUTE,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyPinnedStagingDir(writable)
        }

        val sealed = Files.createDirectory(tempDir.resolve("sealed"))
        Files.setPosixFilePermissions(
            sealed,
            EnumSet.of(
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_EXECUTE,
            ),
        )
        try {
            PortalNativeLibraryBundle.verifyPinnedStagingDir(sealed)
        } finally {
            PortalNativeLibraryBundle.deleteStagedDir(sealed)
        }
        assertFalse(Files.exists(sealed))
    }

    @Test
    fun `verifyLibraryArtifact rejects tampered SHA-256 and writable file mode`(
        @TempDir tempDir: Path,
    ) {
        val fakeSo = Files.write(tempDir.resolve("libfake.so"), ByteArray(64))
        Files.setPosixFilePermissions(
            fakeSo,
            EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_EXECUTE),
        )
        val wrongSha = "b".repeat(64)
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyLibraryArtifact(
                artifact = PortalNativeLibraryArtifact("libfake.so", fakeSo, wrongSha),
                allowedDependencies = emptySet(),
                expectedMachine = ElfDynamicDependencyParser.EM_X86_64,
            )
        }

        val groupWritable = Files.write(tempDir.resolve("libgw.so"), ByteArray(64))
        Files.setPosixFilePermissions(
            groupWritable,
            EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.GROUP_WRITE),
        )
        val sha = PortalNativeImageAttestation.computeSha256(groupWritable)
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyLibraryArtifact(
                artifact = PortalNativeLibraryArtifact("libgw.so", groupWritable, sha),
                allowedDependencies = emptySet(),
                expectedMachine = ElfDynamicDependencyParser.EM_X86_64,
            )
        }
    }

    private fun writeMinimalJar(
        jarPath: Path,
        automaticModuleName: String? = null,
    ) {
        val manifest = Manifest()
        manifest.mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0"
        if (automaticModuleName != null) {
            manifest.mainAttributes.putValue("Automatic-Module-Name", automaticModuleName)
        }
        JarOutputStream(Files.newOutputStream(jarPath), manifest).use { jos ->
            jos.putNextEntry(JarEntry("dummy.txt"))
            jos.write("ok".toByteArray(Charsets.UTF_8))
            jos.closeEntry()
        }
    }

    private fun compileAdapterModuleJar(
        tempDir: Path,
        moduleName: String,
        isOpen: Boolean,
    ): Path {
        val srcDir = Files.createDirectories(tempDir.resolve("src-$moduleName"))
        val outDir = Files.createDirectories(tempDir.resolve("out-$moduleName"))
        val openKw = if (isOpen) "open " else ""
        val moduleInfo = srcDir.resolve("module-info.java")
        Files.writeString(moduleInfo, "${openKw}module $moduleName {}\n")
        val javac = checkNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac required" }
        val rc = javac.run(null, null, null, "-d", outDir.toString(), moduleInfo.toString())
        assertEquals(0, rc, "javac failed for $moduleName")
        val jarPath = tempDir.resolve("$moduleName.jar")
        val manifest = Manifest().apply { mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0" }
        JarOutputStream(Files.newOutputStream(jarPath), manifest).use { jos ->
            val miClass = outDir.resolve("module-info.class")
            jos.putNextEntry(JarEntry("module-info.class"))
            jos.write(Files.readAllBytes(miClass))
            jos.closeEntry()
        }
        return jarPath
    }
}
