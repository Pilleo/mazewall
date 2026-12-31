package dev.mazewall.portal

import dev.mazewall.enforcer.api.PathPin
import dev.mazewall.platform.subprocess.ElfDynamicDependencyParser
import dev.mazewall.portal.internal.PortalNativeImageAttestation
import dev.mazewall.portal.internal.PortalNativeLibraryBundle
import dev.mazewall.portal.internal.PortalWorkerModulePath
import dev.mazewall.portal.internal.VerifiedAdapterModule
import dev.mazewall.portal.internal.WorkerClasspathSplit
import dev.mazewall.portal.spi.FileIdentity
import dev.mazewall.portal.spi.PortalWorkerLaunchSecurity
import dev.mazewall.portal.spi.PosixPathTrust
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.time.Duration
import java.util.EnumSet
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import java.util.zip.CRC32
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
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
                auditCanary = tempDir.resolve("audit-canary"),
                logSeccompDenials = true,
                maxOpenFiles = 128,
            )
        assertEquals(bin.toString(), cmd[0])
        assertTrue(cmd.containsAll(listOf("--inherited-fd", "3", "--allow-scratch-writes", "--isolate-per-call")))
        assertTrue(cmd.containsAll(listOf("--idle-timeout-ms", "15000")))
        assertTrue(cmd.contains("--landlock-canary"))
        assertTrue(cmd.containsAll(listOf("--audit-canary", tempDir.resolve("audit-canary").toString())))
        assertTrue(cmd.contains("--log-seccomp-denials"))
        assertTrue(cmd.containsAll(listOf("--max-open-files", "128")))

        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageAttestation.buildCommand(
                binaryPath = bin,
                spec = spec,
                limits = PortalRuntimeLimits(),
                landlockCanary = null,
                allowScratchWrites = false,
                maxOpenFiles = 0,
            )
        }
    }

    @Test
    fun `PortalNativeImageAttestation verifyBinary enforces standard PT_INTERP and baseline DT_NEEDED`(
        @TempDir tempDir: Path,
    ) {
        Files.setPosixFilePermissions(tempDir, PosixPathTrust.PRIVATE_DIR_PERMISSIONS)
        val hostMachine = ElfDynamicDependencyParser.hostMachine()
        val rxPerms = EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_EXECUTE)

        fun writeElf(
            name: String,
            needed: List<String>,
            interpreter: String?,
        ): PortalNativeImageSpec {
            val path = tempDir.resolve(name)
            Files.write(
                path,
                buildSyntheticElf64Dyn(
                    machine = hostMachine,
                    needed = needed,
                    elfType = ElfDynamicDependencyParser.ET_EXEC,
                    interpreter = interpreter,
                ),
            )
            Files.setPosixFilePermissions(path, rxPerms)
            return PortalNativeImageSpec(path, PortalNativeImageAttestation.computeSha256(path))
        }

        val staticSpec = writeElf("static-worker", needed = emptyList(), interpreter = null)
        PortalNativeImageAttestation.verifyBinary(staticSpec, expectedMachine = hostMachine)

        val baselineSpec =
            writeElf(
                "glibc-worker",
                needed = listOf("libc.so.6", "libm.so.6", "libpthread.so.0", "libz.so.1"),
                interpreter = "/lib64/ld-linux-x86-64.so.2",
            )
        PortalNativeImageAttestation.verifyBinary(baselineSpec, expectedMachine = hostMachine)

        val badInterpSpec =
            writeElf(
                "evil-interp-worker",
                needed = listOf("libc.so.6"),
                interpreter = "/tmp/evil-ld.so",
            )
        val interpErr =
            assertFailsWith<IllegalArgumentException> {
                PortalNativeImageAttestation.verifyBinary(badInterpSpec, expectedMachine = hostMachine)
            }
        assertTrue(interpErr.message.orEmpty().contains("PT_INTERP"), interpErr.message)

        val extraDepSpec =
            writeElf(
                "extra-dep-worker",
                needed = listOf("libc.so.6", "libssl.so.3"),
                interpreter = "/lib64/ld-linux-x86-64.so.2",
            )
        val depErr =
            assertFailsWith<IllegalArgumentException> {
                PortalNativeImageAttestation.verifyBinary(extraDepSpec, expectedMachine = hostMachine)
            }
        assertTrue(depErr.message.orEmpty().contains("libssl.so.3"), depErr.message)

        PortalNativeImageAttestation.verifyBinary(
            extraDepSpec,
            expectedMachine = hostMachine,
            allowedDependencies = PortalNativeImageAttestation.BASELINE_NATIVE_IMAGE_DEPENDENCIES + "libssl.so.3",
        )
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
            PortalNativeLibrarySpec.builder("dev.mazewall.enforcer", jar, validSha).addLibrary(lib).build()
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
                nativeAdapterModules = listOf(adapter),
            )
        assertEquals(listOf(m1, adapterJar), spec.modulePath)
        assertEquals(listOf("dev.mazewall.platform", "dev.mazewall.enforcer", "com.example.adapter"), spec.nativeAccessModules)
        assertFalse("ALL-UNNAMED" in spec.nativeAccessModules)

        assertFailsWith<IllegalArgumentException> {
            PortalWorkerModulePath.childSpec(
                mainArgs = listOf("arg"),
                maxHeap = "64m",
                classpath = "",
                moduleSplit = split,
                extraJvmArgs = emptyList(),
                nativeAdapterModules = listOf(adapter.copy(moduleName = "ALL-UNNAMED")),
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
    fun `verifyExplicitModuleDescriptor rejects MR-JAR versioned open, mismatched, corrupt, odd-cased, and duplicate descriptors`(
        @TempDir tempDir: Path,
    ) {
        val goodBytes = compileModuleInfoBytes(tempDir, "good-root", "com.example.goodmod", isOpen = false)
        val openBytes = compileModuleInfoBytes(tempDir, "evil-open", "com.example.goodmod", isOpen = true)
        val wrongNameBytes = compileModuleInfoBytes(tempDir, "evil-name", "com.example.evilmod", isOpen = false)

        val mrOpenJar = tempDir.resolve("mr-open.jar")
        writeCustomJar(
            mrOpenJar,
            multiRelease = true,
            entries = listOf("module-info.class" to goodBytes, "META-INF/versions/25/module-info.class" to openBytes),
        )
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyExplicitModuleDescriptor(mrOpenJar, "com.example.goodmod")
        }

        val mrWrongNameJar = tempDir.resolve("mr-wrong-name.jar")
        writeCustomJar(
            mrWrongNameJar,
            multiRelease = true,
            entries = listOf("module-info.class" to goodBytes, "META-INF/versions/25/module-info.class" to wrongNameBytes),
        )
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyExplicitModuleDescriptor(mrWrongNameJar, "com.example.goodmod")
        }

        // Reject future-release versioned open descriptor even without Multi-Release manifest flag.
        val futureOpenJar = tempDir.resolve("future-open.jar")
        writeCustomJar(
            futureOpenJar,
            multiRelease = false,
            entries = listOf("module-info.class" to goodBytes, "META-INF/versions/99/module-info.class" to openBytes),
        )
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyExplicitModuleDescriptor(futureOpenJar, "com.example.goodmod")
        }

        // Reject corrupt root and versioned module-info.class descriptors.
        val corruptRootJar = tempDir.resolve("corrupt-root.jar")
        writeCustomJar(corruptRootJar, multiRelease = false, entries = listOf("module-info.class" to byteArrayOf(1, 2, 3, 4)))
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyExplicitModuleDescriptor(corruptRootJar, "com.example.goodmod")
        }

        val corruptVersionedJar = tempDir.resolve("corrupt-versioned.jar")
        writeCustomJar(
            corruptVersionedJar,
            multiRelease = true,
            entries = listOf("module-info.class" to goodBytes, "META-INF/versions/25/module-info.class" to byteArrayOf(0xCA.toByte(), 0xFE.toByte())),
        )
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyExplicitModuleDescriptor(corruptVersionedJar, "com.example.goodmod")
        }

        // Reject odd-cased / non-canonical module-info.class entries.
        val oddRootCaseJar = tempDir.resolve("odd-root-case.jar")
        writeCustomJar(oddRootCaseJar, multiRelease = false, entries = listOf("MODULE-INFO.CLASS" to goodBytes))
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyExplicitModuleDescriptor(oddRootCaseJar, "com.example.goodmod")
        }

        val oddVersionedCaseJar = tempDir.resolve("odd-versioned-case.jar")
        writeCustomJar(
            oddVersionedCaseJar,
            multiRelease = true,
            entries = listOf("module-info.class" to goodBytes, "meta-inf/versions/25/module-info.class" to goodBytes),
        )
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyExplicitModuleDescriptor(oddVersionedCaseJar, "com.example.goodmod")
        }

        // Reject versioned-only module-info.class when Multi-Release: true is absent (ModuleFinder sees automatic module).
        val unflaggedVersionedOnlyJar = tempDir.resolve("unflagged-versioned-only.jar")
        writeCustomJar(
            unflaggedVersionedOnlyJar,
            multiRelease = false,
            entries = listOf("META-INF/versions/21/module-info.class" to goodBytes),
        )
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyExplicitModuleDescriptor(unflaggedVersionedOnlyJar, "com.example.goodmod")
        }

        // Reject duplicate module-info.class entries in ZIP central directory.
        val dupJar = tempDir.resolve("duplicate-mi.jar")
        writeStoredZipWithDuplicates(
            dupJar,
            listOf(
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\r\n\r\n".toByteArray(Charsets.UTF_8),
                "module-info.class" to goodBytes,
                "module-info.class" to openBytes,
            ),
        )
        val dupErr =
            assertFailsWith<IllegalArgumentException> {
                PortalNativeLibraryBundle.verifyExplicitModuleDescriptor(dupJar, "com.example.goodmod")
            }
        assertTrue(dupErr.message.orEmpty().contains("duplicate", ignoreCase = true), dupErr.message)
    }

    @Test
    fun `verifyExplicitModuleDescriptor accepts valid Multi-Release JAR descriptors`(
        @TempDir tempDir: Path,
    ) {
        val goodRoot = compileModuleInfoBytes(tempDir, "mr-ok-root", "com.example.mrmod", isOpen = false)
        val goodV21 = compileModuleInfoBytes(tempDir, "mr-ok-v21", "com.example.mrmod", isOpen = false)

        val mrBothJar = tempDir.resolve("mr-both.jar")
        writeCustomJar(
            mrBothJar,
            multiRelease = true,
            entries = listOf("module-info.class" to goodRoot, "META-INF/versions/21/module-info.class" to goodV21),
        )
        PortalNativeLibraryBundle.verifyExplicitModuleDescriptor(mrBothJar, "com.example.mrmod")

        val mrVersionedOnlyJar = tempDir.resolve("mr-v21-only.jar")
        writeCustomJar(
            mrVersionedOnlyJar,
            multiRelease = true,
            entries = listOf("META-INF/versions/21/module-info.class" to goodV21),
        )
        PortalNativeLibraryBundle.verifyExplicitModuleDescriptor(mrVersionedOnlyJar, "com.example.mrmod")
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
    fun `stageAndVerifyLibrary rejects tampered SHA-256 and writable file mode`(
        @TempDir tempDir: Path,
    ) {
        val stageDir = Files.createTempDirectory(tempDir, "stage-", PosixPathTrust.privateDirectoryAttributes())
        val fakeSo = Files.write(tempDir.resolve("libfake.so"), ByteArray(64))
        Files.setPosixFilePermissions(
            fakeSo,
            EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_EXECUTE),
        )
        val wrongSha = "b".repeat(64)
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.stageAndVerifyLibrary(
                stagingDir = stageDir,
                artifact = PortalNativeLibraryArtifact("libfake.so", fakeSo, wrongSha),
                allowedDependencies = emptySet(),
                expectedMachine = ElfDynamicDependencyParser.EM_X86_64,
            )
        }

        val worldWritable = Files.write(tempDir.resolve("libww.so"), ByteArray(64))
        Files.setPosixFilePermissions(
            worldWritable,
            EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OTHERS_WRITE),
        )
        val sha = PortalNativeImageAttestation.computeSha256(worldWritable)
        val err =
            assertFailsWith<IllegalArgumentException> {
                PortalNativeLibraryBundle.stageAndVerifyLibrary(
                    stagingDir = stageDir,
                    artifact = PortalNativeLibraryArtifact("libww.so", worldWritable, sha),
                    allowedDependencies = emptySet(),
                    expectedMachine = ElfDynamicDependencyParser.EM_X86_64,
                )
            }
        assertTrue(err.message.orEmpty().contains("world-writable"), err.message)
    }

    @Test
    fun `verifyAndStage stages sealed 0500 libraries and 0400 adapter jar immune to source mutation`(
        @TempDir tempDir: Path,
    ) {
        val stagingParent = Files.createTempDirectory(tempDir, "parent-", PosixPathTrust.privateDirectoryAttributes())
        val hostMachine = ElfDynamicDependencyParser.hostMachine()
        val sourceSo = tempDir.resolve("libsynth.so")
        Files.write(sourceSo, buildSyntheticElf64Dyn(hostMachine, listOf("libc.so.6")))
        // Owner-writable source files must still stage into immutable sealed copies.
        Files.setPosixFilePermissions(sourceSo, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
        val soSha = PortalNativeImageAttestation.computeSha256(sourceSo)
        val sourceSoId = PortalNativeImageAttestation.readIdentity(sourceSo)

        val adapterModuleName = "com.example.stagedadapter"
        val sourceAdapterJar = compileAdapterModuleJar(tempDir, adapterModuleName, isOpen = false)
        Files.setPosixFilePermissions(sourceAdapterJar, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
        val adapterSha = PortalNativeImageAttestation.computeSha256(sourceAdapterJar)
        val sourceAdapterId = PortalNativeImageAttestation.readIdentity(sourceAdapterJar)

        val spec =
            PortalNativeLibrarySpec
                .builder(adapterModuleName, sourceAdapterJar, adapterSha)
                .addLibrary(PortalNativeLibraryArtifact("libsynth.so", sourceSo, soSha))
                .allowedDependencies(setOf("libc.so.6"))
                .stagingParentDirectory(stagingParent)
                .build()

        val staged = PortalNativeLibraryBundle.verifyAndStage(spec, expectedMachine = hostMachine)
        try {
            PortalNativeLibraryBundle.verifyPinnedStagingDir(staged.stagingDir)
            assertEquals(1, staged.stagedLibraries.size)
            val (stagedSo, stagedSoPin) = staged.stagedLibraries.entries.single()
            assertEquals(staged.stagingDir, stagedSo.parent)
            assertEquals("libsynth.so", stagedSo.fileName.toString())
            assertNotEquals(sourceSo, stagedSo)
            assertEquals(
                EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_EXECUTE),
                Files.getPosixFilePermissions(stagedSo),
            )
            val stagedSoId = PortalNativeImageAttestation.readIdentity(stagedSo)
            assertEquals(PathPin.Pinned(stagedSoId.dev, stagedSoId.ino), stagedSoPin)
            assertNotEquals(sourceSoId, stagedSoId)

            val stagedAdapter = staged.adapterModule
            assertEquals(staged.stagingDir, stagedAdapter.jarPath.parent)
            assertEquals("adapter.jar", stagedAdapter.jarPath.fileName.toString())
            assertNotEquals(sourceAdapterJar, stagedAdapter.jarPath)
            assertEquals(PosixPathTrust.READ_ONLY_OWNER_FILE_PERMISSIONS, Files.getPosixFilePermissions(stagedAdapter.jarPath))
            assertEquals(PortalNativeImageAttestation.readIdentity(stagedAdapter.jarPath), stagedAdapter.identity)
            assertNotEquals(sourceAdapterId, stagedAdapter.identity)
            assertEquals(stagedAdapter.jarPath, PortalClasspath.verifyPinnedFile(stagedAdapter.jarPath, stagedAdapter.identity))

            // Mutating and deleting the original source files after verifyAndStage must not affect staged copies.
            Files.write(sourceSo, "tampered-so".toByteArray(Charsets.UTF_8))
            Files.write(sourceAdapterJar, "tampered-jar".toByteArray(Charsets.UTF_8))
            Files.delete(sourceSo)
            Files.delete(sourceAdapterJar)

            assertEquals(soSha, PortalNativeImageAttestation.computeSha256(stagedSo))
            assertEquals(adapterSha, PortalNativeImageAttestation.computeSha256(stagedAdapter.jarPath))
            assertEquals(stagedAdapter.jarPath, PortalClasspath.verifyPinnedFile(stagedAdapter.jarPath, stagedAdapter.identity))
            PortalNativeLibraryBundle.verifyExplicitModuleDescriptor(stagedAdapter.jarPath, adapterModuleName)
        } finally {
            PortalNativeLibraryBundle.deleteStagedDir(staged.stagingDir)
        }
        assertFalse(Files.exists(staged.stagingDir))
    }

    @Test
    fun `verifyAndStage rolls back staging directory on library or MR-JAR adapter verification failure`(
        @TempDir tempDir: Path,
    ) {
        val stagingParent = Files.createTempDirectory(tempDir, "rollback-parent-", PosixPathTrust.privateDirectoryAttributes())
        val hostMachine = ElfDynamicDependencyParser.hostMachine()
        val sourceSo = tempDir.resolve("libfail.so")
        Files.write(sourceSo, buildSyntheticElf64Dyn(hostMachine, listOf("libc.so.6")))
        Files.setPosixFilePermissions(sourceSo, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
        val soSha = PortalNativeImageAttestation.computeSha256(sourceSo)

        val goodBytes = compileModuleInfoBytes(tempDir, "rb-good", "com.example.rollbackmod", isOpen = false)
        val openBytes = compileModuleInfoBytes(tempDir, "rb-open", "com.example.rollbackmod", isOpen = true)
        val badMrAdapter = tempDir.resolve("rb-mr-open.jar")
        writeCustomJar(
            badMrAdapter,
            multiRelease = true,
            entries = listOf("module-info.class" to goodBytes, "META-INF/versions/25/module-info.class" to openBytes),
        )
        Files.setPosixFilePermissions(badMrAdapter, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
        val badMrSha = PortalNativeImageAttestation.computeSha256(badMrAdapter)

        val mrFailureSpec =
            PortalNativeLibrarySpec
                .builder("com.example.rollbackmod", badMrAdapter, badMrSha)
                .addLibrary(PortalNativeLibraryArtifact("libfail.so", sourceSo, soSha))
                .allowedDependencies(setOf("libc.so.6"))
                .stagingParentDirectory(stagingParent)
                .build()
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyAndStage(mrFailureSpec, expectedMachine = hostMachine)
        }
        Files.list(stagingParent).use { assertTrue(it.findAny().isEmpty, "staging directory leaked after MR-JAR failure") }

        val validAdapter = compileAdapterModuleJar(tempDir, "com.example.rollbackmod", isOpen = false)
        Files.setPosixFilePermissions(validAdapter, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
        val validAdapterSha = PortalNativeImageAttestation.computeSha256(validAdapter)
        val unlistedDepSpec =
            PortalNativeLibrarySpec
                .builder("com.example.rollbackmod", validAdapter, validAdapterSha)
                .addLibrary(PortalNativeLibraryArtifact("libfail.so", sourceSo, soSha))
                .allowedDependencies(emptySet())
                .stagingParentDirectory(stagingParent)
                .build()
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyAndStage(unlistedDepSpec, expectedMachine = hostMachine)
        }
        Files.list(stagingParent).use { assertTrue(it.findAny().isEmpty, "staging directory leaked after DT_NEEDED failure") }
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

    private fun compileModuleInfoBytes(
        tempDir: Path,
        tag: String,
        moduleName: String,
        isOpen: Boolean,
    ): ByteArray {
        val srcDir = Files.createDirectories(tempDir.resolve("src-$tag"))
        val outDir = Files.createDirectories(tempDir.resolve("out-$tag"))
        val openKw = if (isOpen) "open " else ""
        val moduleInfo = srcDir.resolve("module-info.java")
        Files.writeString(moduleInfo, "${openKw}module $moduleName {}\n")
        val javac = checkNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac required" }
        val rc = javac.run(null, null, null, "-d", outDir.toString(), moduleInfo.toString())
        assertEquals(0, rc, "javac failed for $moduleName")
        return Files.readAllBytes(outDir.resolve("module-info.class"))
    }

    private fun compileAdapterModuleJar(
        tempDir: Path,
        moduleName: String,
        isOpen: Boolean,
    ): Path {
        val miBytes = compileModuleInfoBytes(tempDir, "$moduleName-$isOpen", moduleName, isOpen)
        val jarPath = tempDir.resolve("$moduleName.jar")
        writeCustomJar(jarPath, multiRelease = false, entries = listOf("module-info.class" to miBytes))
        return jarPath
    }

    private fun writeCustomJar(
        jarPath: Path,
        multiRelease: Boolean,
        entries: List<Pair<String, ByteArray>>,
    ) {
        val manifest =
            Manifest().apply {
                mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0"
                if (multiRelease) {
                    mainAttributes.putValue("Multi-Release", "true")
                }
            }
        JarOutputStream(Files.newOutputStream(jarPath), manifest).use { jos ->
            for ((name, bytes) in entries) {
                jos.putNextEntry(JarEntry(name))
                jos.write(bytes)
                jos.closeEntry()
            }
        }
    }

    private fun writeStoredZipWithDuplicates(
        zipPath: Path,
        entries: List<Pair<String, ByteArray>>,
    ) {
        val localOut = ByteArrayOutputStream()
        val centralOut = ByteArrayOutputStream()
        for ((name, data) in entries) {
            val nameBytes = name.toByteArray(Charsets.UTF_8)
            val crc = CRC32().apply { update(data) }.value.toInt()
            val localOffset = localOut.size()
            val lfh =
                ByteBuffer.allocate(30).order(ByteOrder.LITTLE_ENDIAN).apply {
                    putInt(0x04034b50)
                    putShort(20)
                    putShort(0)
                    putShort(0)
                    putShort(0)
                    putShort(0)
                    putInt(crc)
                    putInt(data.size)
                    putInt(data.size)
                    putShort(nameBytes.size.toShort())
                    putShort(0)
                }
            localOut.write(lfh.array())
            localOut.write(nameBytes)
            localOut.write(data)

            val cdh =
                ByteBuffer.allocate(46).order(ByteOrder.LITTLE_ENDIAN).apply {
                    putInt(0x02014b50)
                    putShort(20)
                    putShort(20)
                    putShort(0)
                    putShort(0)
                    putShort(0)
                    putShort(0)
                    putInt(crc)
                    putInt(data.size)
                    putInt(data.size)
                    putShort(nameBytes.size.toShort())
                    putShort(0)
                    putShort(0)
                    putShort(0)
                    putShort(0)
                    putInt(0)
                    putInt(localOffset)
                }
            centralOut.write(cdh.array())
            centralOut.write(nameBytes)
        }
        val cdOffset = localOut.size()
        val cdBytes = centralOut.toByteArray()
        val eocd =
            ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN).apply {
                putInt(0x06054b50)
                putShort(0)
                putShort(0)
                putShort(entries.size.toShort())
                putShort(entries.size.toShort())
                putInt(cdBytes.size)
                putInt(cdOffset)
                putShort(0)
            }
        val full = ByteArrayOutputStream()
        full.write(localOut.toByteArray())
        full.write(cdBytes)
        full.write(eocd.array())
        Files.write(zipPath, full.toByteArray())
    }

    private fun buildSyntheticElf64Dyn(
        machine: Int,
        needed: List<String>,
        elfType: Int = ElfDynamicDependencyParser.ET_DYN,
        interpreter: String? = null,
    ): ByteArray {
        val strtabStream = ArrayList<Byte>().apply { add(0) }
        val neededOffsets =
            needed.map { dep ->
                val offset = strtabStream.size.toLong()
                dep.toByteArray(Charsets.US_ASCII).forEach(strtabStream::add)
                strtabStream.add(0)
                offset
            }
        val strtabBytes = strtabStream.toByteArray()
        val dynEntries =
            buildList {
                neededOffsets.forEach { add(1L to it) } // DT_NEEDED
                add(5L to 0x2000L) // DT_STRTAB
                add(10L to strtabBytes.size.toLong()) // DT_STRSZ
                add(0L to 0L) // DT_NULL
            }
        val interpBytes =
            interpreter?.let { it.toByteArray(Charsets.US_ASCII) + byteArrayOf(0) } ?: ByteArray(0)
        val ehdrSize = 64
        val phdrSize = 56
        val phnum = if (interpreter != null) 4 else 3
        val dynOffset = (ehdrSize + phdrSize * phnum).toLong()
        val dynSize = (dynEntries.size * 16).toLong()
        val strtabOffset = dynOffset + dynSize
        val interpOffset = strtabOffset + strtabBytes.size
        val buf = ByteBuffer.allocate((interpOffset + interpBytes.size).toInt()).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(0, 0x7F.toByte())
        buf.put(1, 'E'.code.toByte())
        buf.put(2, 'L'.code.toByte())
        buf.put(3, 'F'.code.toByte())
        buf.put(4, 2.toByte())
        buf.put(5, 1.toByte())
        buf.put(6, 1.toByte())
        buf.putShort(16, elfType.toShort())
        buf.putShort(18, machine.toShort())
        buf.putInt(20, 1)
        buf.putLong(32, ehdrSize.toLong())
        buf.putShort(52, ehdrSize.toShort())
        buf.putShort(54, phdrSize.toShort())
        buf.putShort(56, phnum.toShort())

        var phdrIdx = 0

        fun writePhdr(
            type: Int,
            offset: Long,
            vaddr: Long,
            size: Long,
        ) {
            val base = ehdrSize + phdrIdx * phdrSize
            phdrIdx++
            buf.putInt(base + 0, type)
            buf.putLong(base + 8, offset)
            buf.putLong(base + 16, vaddr)
            buf.putLong(base + 24, vaddr)
            buf.putLong(base + 32, size)
            buf.putLong(base + 40, size)
        }

        writePhdr(1, strtabOffset, 0x2000L, strtabBytes.size.toLong()) // PT_LOAD for DT_STRTAB
        writePhdr(1, dynOffset, 0x1000L, dynSize) // PT_LOAD for PT_DYNAMIC
        writePhdr(2, dynOffset, 0x1000L, dynSize) // PT_DYNAMIC
        if (interpreter != null) {
            writePhdr(3, interpOffset, 0x3000L, interpBytes.size.toLong()) // PT_INTERP
        }

        var pos = dynOffset.toInt()
        for ((tag, value) in dynEntries) {
            buf.putLong(pos, tag)
            buf.putLong(pos + 8, value)
            pos += 16
        }
        buf.position(strtabOffset.toInt())
        buf.put(strtabBytes)
        if (interpBytes.isNotEmpty()) {
            buf.position(interpOffset.toInt())
            buf.put(interpBytes)
        }
        return buf.array()
    }
}
