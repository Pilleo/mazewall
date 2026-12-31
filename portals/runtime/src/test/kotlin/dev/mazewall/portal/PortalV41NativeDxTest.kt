@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal

import dev.mazewall.platform.process.JvmChildProcess
import dev.mazewall.platform.process.JvmLaunchPreparation
import dev.mazewall.platform.subprocess.ElfDynamicDependencyParser
import dev.mazewall.portal.internal.PortalDiagnosticMessages
import dev.mazewall.portal.internal.PortalNativeImageAttestation
import dev.mazewall.portal.internal.PortalNativeLibraryBundle
import dev.mazewall.portal.internal.PortalPreExecLauncher
import dev.mazewall.portal.internal.PortalWorkerModulePath
import dev.mazewall.portal.internal.StartupAttempt
import dev.mazewall.portal.internal.VerifiedAdapterModule
import dev.mazewall.portal.internal.WorkerClasspathSplit
import dev.mazewall.portal.internal.wrapWorkerStartupFailure
import dev.mazewall.portal.spi.ClasspathTrustContext
import dev.mazewall.portal.spi.FileIdentity
import dev.mazewall.portal.spi.PortalLaunchPreparationMode
import dev.mazewall.portal.spi.PortalWorkerLaunchSecurity
import dev.mazewall.portal.spi.PosixPathTrust
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.util.EnumSet
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

internal class PortalV41NativeDxTest {
    private val validSha = "a".repeat(64)

    interface DummyContract {
        fun ping(value: String): String
    }

    @Test
    fun `additionalJdkModules accepts closed allowlist, emits broker add-modules, and rejects unsafe modules`(
        @TempDir tempDir: Path,
    ) {
        val allAllowed = PortalIsolateConfig.ALLOWED_ADDITIONAL_JDK_MODULES
        assertEquals(
            setOf(
                "java.sql",
                "java.xml",
                "java.logging",
                "java.naming",
                "java.desktop",
                "java.datatransfer",
                "java.prefs",
                "java.transaction.xa",
            ),
            allAllowed,
        )
        val config = PortalIsolateConfig(additionalJdkModules = allAllowed)
        assertEquals(allAllowed, config.additionalJdkModules)

        for (forbidden in listOf(
            "jdk.attach",
            "jdk.compiler",
            "java.instrument",
            "jdk.unsupported",
            "java.net.http",
            "java.management",
            "ALL-SYSTEM",
            "",
        )) {
            val err =
                assertFailsWith<IllegalArgumentException>("Expected rejection for module '$forbidden'") {
                    PortalIsolateConfig(additionalJdkModules = setOf(forbidden))
                }
            assertTrue(err.message.orEmpty().contains("Disallowed or unsupported JDK module"), err.message)
        }

        // Cannot combine additionalJdkModules with Path A nativeImage.
        assertFailsWith<IllegalArgumentException> {
            PortalIsolateConfig(
                nativeImage = PortalNativeImageSpec(tempDir.resolve("worker"), validSha),
                additionalJdkModules = setOf("java.sql"),
            )
        }

        // Caller-supplied raw --add-modules in jvmArgs remains strictly forbidden.
        assertFailsWith<IllegalArgumentException> {
            PortalWorkerLaunchSecurity.validateWorkerJvmArgs(listOf("--add-modules=java.sql"))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalWorkerLaunchSecurity.validateWorkerJvmArgs(listOf("--add-modules", "java.sql"))
        }

        // Broker-owned childSpec merges verified adapter modules + allowlisted JDK modules onto --add-modules.
        val m1 = tempDir.resolve("platform.jar")
        val adapter1 = VerifiedAdapterModule("com.example.adapter1", tempDir.resolve("adapter1.jar"), validSha, FileIdentity(1L, 1L))
        val adapter2 = VerifiedAdapterModule("com.example.adapter2", tempDir.resolve("adapter2.jar"), validSha, FileIdentity(1L, 2L))
        val split = WorkerClasspathSplit(modulePath = listOf(m1), guestClasspath = listOf(tempDir.resolve("guest.jar")))
        val spec =
            PortalWorkerModulePath.childSpec(
                mainArgs = listOf("arg"),
                maxHeap = "64m",
                classpath = "",
                moduleSplit = split,
                extraJvmArgs = emptyList(),
                nativeAdapterModules = listOf(adapter1, adapter2),
                additionalJdkModules = setOf("java.xml", "java.sql"),
            )
        assertEquals(listOf(m1, adapter1.jarPath, adapter2.jarPath), spec.modulePath)
        assertEquals(
            listOf("dev.mazewall.platform", "dev.mazewall.enforcer", "com.example.adapter1", "com.example.adapter2"),
            spec.nativeAccessModules,
        )
        assertEquals(listOf("com.example.adapter1", "com.example.adapter2", "java.sql", "java.xml"), spec.addModules)
        val cmd = JvmChildProcess.commandLine(spec)
        assertTrue("--add-modules=com.example.adapter1,com.example.adapter2,java.sql,java.xml" in cmd, cmd.toString())
        assertTrue(
            "--enable-native-access=dev.mazewall.platform,dev.mazewall.enforcer,com.example.adapter1,com.example.adapter2" in cmd,
            cmd.toString(),
        )
    }

    @Test
    fun `multi-adapter PortalNativeLibrarySpec stages all adapters and reports caller-supplied paths in errors`(
        @TempDir tempDir: Path,
    ) {
        val stagingParent = Files.createTempDirectory(tempDir, "multi-stage-", PosixPathTrust.privateDirectoryAttributes())
        val hostMachine = ElfDynamicDependencyParser.hostMachine()
        val sourceSo = tempDir.resolve("my-custom-native.so")
        Files.write(sourceSo, buildSyntheticElf64(hostMachine, listOf("libc.so.6", "libunlisted.so.1")))
        Files.setPosixFilePermissions(sourceSo, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
        val soSha = PortalNativeImageAttestation.computeSha256(sourceSo)

        val primaryJar = compileAdapterJar(tempDir, "com.example.primary", "primary-caller-name.jar", isOpen = false)
        val secondaryJar = compileAdapterJar(tempDir, "com.example.secondary", "secondary-caller-name.jar", isOpen = false)
        val primarySha = PortalNativeImageAttestation.computeSha256(primaryJar)
        val secondarySha = PortalNativeImageAttestation.computeSha256(secondaryJar)

        // Duplicate adapter module name fails closed.
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibrarySpec
                .builder("com.example.primary", primaryJar, primarySha)
                .addAdapterModule("com.example.primary", secondaryJar, secondarySha)
                .addLibrary(PortalNativeLibraryArtifact("libcustom.so", sourceSo, soSha))
                .build()
        }
        // Reserved or ALL-UNNAMED additional adapter module fails closed.
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibrarySpec
                .builder("com.example.primary", primaryJar, primarySha)
                .addAdapterModule("ALL-UNNAMED", secondaryJar, secondarySha)
                .addLibrary(PortalNativeLibraryArtifact("libcustom.so", sourceSo, soSha))
                .build()
        }

        // Valid two-adapter staging produces adapter.jar + adapter-1.jar at mode 0400.
        val validSpec =
            PortalNativeLibrarySpec
                .builder("com.example.primary", primaryJar, primarySha)
                .addAdapterModule("com.example.secondary", secondaryJar, secondarySha)
                .addLibrary(PortalNativeLibraryArtifact("libcustom.so", sourceSo, soSha))
                .allowedDependencies(setOf("libc.so.6", "libunlisted.so.1"))
                .stagingParentDirectory(stagingParent)
                .build()
        assertEquals(2, validSpec.adapterModules.size)

        val staged = PortalNativeLibraryBundle.verifyAndStage(validSpec, expectedMachine = hostMachine)
        try {
            assertEquals(2, staged.adapterModules.size)
            val firstAdapter = staged.adapterModules[0]
            val secondAdapter = staged.adapterModules[1]
            assertEquals("adapter.jar", firstAdapter.jarPath.fileName.toString())
            assertEquals("adapter-1.jar", secondAdapter.jarPath.fileName.toString())
            assertEquals("com.example.primary", firstAdapter.moduleName)
            assertEquals("com.example.secondary", secondAdapter.moduleName)
            assertEquals(PosixPathTrust.READ_ONLY_OWNER_FILE_PERMISSIONS, Files.getPosixFilePermissions(secondAdapter.jarPath))
        } finally {
            PortalNativeLibraryBundle.deleteStagedDir(staged.stagingDir)
        }

        // Unlisted DT_NEEDED error reports caller-supplied .so path, not staged path.
        val dtNeededErr =
            assertFailsWith<IllegalArgumentException> {
                PortalNativeLibraryBundle.verifyAndStage(
                    validSpec.copy(allowedDependencies = setOf("libc.so.6")),
                    expectedMachine = hostMachine,
                )
            }
        assertTrue(sourceSo.toString() in dtNeededErr.message.orEmpty(), dtNeededErr.message)
        assertFalse("libcustom.so" in dtNeededErr.message.orEmpty(), dtNeededErr.message)

        // SHA-256 mismatch on secondary adapter reports caller-supplied secondary JAR filename, not adapter-1.jar.
        val badShaAdapterErr =
            assertFailsWith<IllegalArgumentException> {
                PortalNativeLibraryBundle.verifyAndStage(
                    PortalNativeLibrarySpec
                        .builder("com.example.primary", primaryJar, primarySha)
                        .addAdapterModule("com.example.secondary", secondaryJar, "f".repeat(64))
                        .addLibrary(PortalNativeLibraryArtifact("libcustom.so", sourceSo, soSha))
                        .allowedDependencies(setOf("libc.so.6", "libunlisted.so.1"))
                        .stagingParentDirectory(stagingParent)
                        .build(),
                    expectedMachine = hostMachine,
                )
            }
        assertTrue("secondary-caller-name.jar" in badShaAdapterErr.message.orEmpty(), badShaAdapterErr.message)
        assertFalse("adapter-1.jar" in badShaAdapterErr.message.orEmpty(), badShaAdapterErr.message)

        // Open module-info on primary adapter reports caller-supplied JAR filename, not adapter.jar.
        val openAdapter = compileAdapterJar(tempDir, "com.example.openmod", "caller-open-mod.jar", isOpen = true)
        val openSha = PortalNativeImageAttestation.computeSha256(openAdapter)
        val openErr =
            assertFailsWith<IllegalArgumentException> {
                PortalNativeLibraryBundle.verifyAndStage(
                    PortalNativeLibrarySpec
                        .builder("com.example.openmod", openAdapter, openSha)
                        .addLibrary(PortalNativeLibraryArtifact("libcustom.so", sourceSo, soSha))
                        .allowedDependencies(setOf("libc.so.6", "libunlisted.so.1"))
                        .stagingParentDirectory(stagingParent)
                        .build(),
                    expectedMachine = hostMachine,
                )
            }
        assertTrue("caller-open-mod.jar" in openErr.message.orEmpty(), openErr.message)
        assertFalse("/adapter.jar" in openErr.message.orEmpty(), openErr.message)
    }

    @Test
    fun `broker injects LD_LIBRARY_PATH strictly after stripping env and PortalLaunchContract verifies pinned dir`(
        @TempDir tempDir: Path,
    ) {
        val sealedDir = Files.createDirectory(tempDir.resolve("pinned-0500"))
        Files.setPosixFilePermissions(
            sealedDir,
            EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_EXECUTE),
        )
        try {
            val hostilePrep =
                JvmLaunchPreparation { builder ->
                    builder.environment().clear()
                    builder.environment()["LD_LIBRARY_PATH"] = "/tmp/attacker-libs"
                    builder.environment()["LD_PRELOAD"] = "/tmp/evil.so"
                    builder.environment()[PortalLaunchMarker.APPROVED.environmentName] = "v1"
                }
            val ctx =
                PortalPreExecLauncher.materializeLaunchContext(
                    command = listOf("/usr/bin/java"),
                    preparation = hostilePrep,
                    brokerNativeLibraryDir = sealedDir,
                )
            assertEquals(sealedDir.toString(), ctx.environment["LD_LIBRARY_PATH"])
            assertFalse("LD_PRELOAD" in ctx.environment)
            assertEquals("v1", ctx.environment[PortalLaunchMarker.APPROVED.environmentName])

            val contract = PortalLaunchProfile.strict(markers = mapOf(PortalLaunchMarker.APPROVED to "v1")).contract()
            // Strict contract accepts verified broker-pinned LD_LIBRARY_PATH matching java.library.path.
            contract.checkMarkers(
                env = ctx.environment,
                javaLibraryPath = sealedDir.toString(),
                verifyPinnedDir = { path -> path == sealedDir },
            )
            // Mismatched java.library.path fails closed.
            assertFailsWith<IllegalArgumentException> {
                contract.checkMarkers(
                    env = ctx.environment,
                    javaLibraryPath = "/other/dir",
                    verifyPinnedDir = { true },
                )
            }
            // Colon-separated multi-directory LD_LIBRARY_PATH fails closed.
            assertFailsWith<IllegalArgumentException> {
                contract.checkMarkers(
                    env = mapOf(PortalLaunchMarker.APPROVED.environmentName to "v1", "LD_LIBRARY_PATH" to "$sealedDir:/tmp"),
                    javaLibraryPath = "$sealedDir:/tmp",
                    verifyPinnedDir = { true },
                )
            }
            // Untrusted / non-0500 directory fails closed.
            assertFailsWith<IllegalArgumentException> {
                contract.checkMarkers(
                    env = ctx.environment,
                    javaLibraryPath = sealedDir.toString(),
                    verifyPinnedDir = { false },
                )
            }
            // Extra unexpected env var alongside LD_LIBRARY_PATH fails closed.
            assertFailsWith<IllegalArgumentException> {
                contract.checkMarkers(
                    env = ctx.environment + ("EXTRA_VAR" to "1"),
                    javaLibraryPath = sealedDir.toString(),
                    verifyPinnedDir = { true },
                )
            }
        } finally {
            PortalNativeLibraryBundle.deleteStagedDir(sealedDir)
        }

        // Writable 0700 directory must be rejected by materializeLaunchContext.
        val writableDir = Files.createDirectory(tempDir.resolve("writable-0700"))
        Files.setPosixFilePermissions(writableDir, PosixPathTrust.PRIVATE_DIR_PERMISSIONS)
        assertFailsWith<IllegalArgumentException> {
            PortalPreExecLauncher.materializeLaunchContext(
                command = listOf("/usr/bin/java"),
                preparation = PortalLaunchProfile.strict().preparation,
                brokerNativeLibraryDir = writableDir,
            )
        }
    }

    @Test
    fun `PortalLaunchProfile strict jvmArgs and withJvmArgs preserve strict contract and validate flags`() {
        val strictWithArgs =
            PortalLaunchProfile.strict(
                markers = mapOf(PortalLaunchMarker.APPROVED to "ok"),
                jvmArgs = listOf("-Dapp.mode=isolated"),
            )
        assertEquals(PortalLaunchPreparationMode.STRICT, strictWithArgs.contract().preparationMode)
        assertEquals(listOf("-Dapp.mode=isolated"), strictWithArgs.jvmArgs)

        val updated = strictWithArgs.withJvmArgs(listOf("-Dapp.mode=updated", "-Dother=1"))
        assertEquals(PortalLaunchPreparationMode.STRICT, updated.contract().preparationMode)
        assertEquals(strictWithArgs.contract().identity, updated.contract().identity)
        assertEquals(listOf("-Dapp.mode=updated", "-Dother=1"), updated.jvmArgs)

        assertFailsWith<IllegalArgumentException> {
            PortalLaunchProfile.strict().withJvmArgs(listOf("--add-modules=java.sql"))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalLaunchProfile.strict(jvmArgs = listOf("--enable-native-access=ALL-UNNAMED"))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalLaunchProfile.strict(jvmArgs = listOf("-Djava.library.path=/tmp/evil"))
        }
    }

    @Test
    fun `Path A PortalNativeImageAttestation honors UPG 0775 and spec allowedDependencies`(
        @TempDir tempDir: Path,
    ) {
        val upgDir = Files.createDirectory(tempDir.resolve("upg-0775"))
        val perms0775 =
            EnumSet.of(
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE,
                PosixFilePermission.OWNER_EXECUTE,
                PosixFilePermission.GROUP_READ,
                PosixFilePermission.GROUP_WRITE,
                PosixFilePermission.GROUP_EXECUTE,
                PosixFilePermission.OTHERS_READ,
                PosixFilePermission.OTHERS_EXECUTE,
            )
        Files.setPosixFilePermissions(upgDir, perms0775)
        val hostMachine = ElfDynamicDependencyParser.hostMachine()
        val bin = upgDir.resolve("native-worker-upg")
        Files.write(
            bin,
            buildSyntheticElf64(
                machine = hostMachine,
                needed = listOf("libc.so.6", "libssl.so.3"),
                elfType = ElfDynamicDependencyParser.ET_EXEC,
                interpreter = "/lib64/ld-linux-x86-64.so.2",
            ),
        )
        Files.setPosixFilePermissions(bin, perms0775)
        val sha = PortalNativeImageAttestation.computeSha256(bin)
        val uid = PosixPathTrust.currentUid()
        val gid = PosixPathTrust.currentGid()

        // Invalid allowedDependencies entries fail closed on PortalNativeImageSpec.
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageSpec(bin, sha, allowedDependencies = setOf("../libevil.so"))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageSpec(bin, sha, allowedDependencies = setOf(""))
        }

        val specWithExtraDep =
            PortalNativeImageSpec
                .builder(bin, sha)
                .addAllowedDependency("libssl.so.3")
                .build()
        val trustedUpg =
            ClasspathTrustContext(
                currentUid = uid,
                currentGid = gid,
                isSingleMemberUpg = true,
                hasNoPosixAccessAcl = { true },
            )
        // Succeeds under single-member UPG with no POSIX ACL and declared allowedDependencies.
        val verified =
            PortalNativeImageAttestation.verifyBinary(
                spec = specWithExtraDep,
                expectedUid = uid,
                expectedMachine = hostMachine,
                trustContext = trustedUpg,
            )
        assertEquals(sha, verified.sha256)

        // Fails closed when spec omits libssl.so.3.
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageAttestation.verifyBinary(
                spec = PortalNativeImageSpec(bin, sha),
                expectedUid = uid,
                expectedMachine = hostMachine,
                trustContext = trustedUpg,
            )
        }

        // Fails closed when group is NOT a single-member UPG.
        val nonUpg = trustedUpg.copy(isSingleMemberUpg = false)
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageAttestation.verifyBinary(
                spec = specWithExtraDep,
                expectedUid = uid,
                expectedMachine = hostMachine,
                trustContext = nonUpg,
            )
        }

        // Fails closed when POSIX access ACL is present.
        val withAcl = trustedUpg.copy(hasNoPosixAccessAcl = { false })
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageAttestation.verifyBinary(
                spec = specWithExtraDep,
                expectedUid = uid,
                expectedMachine = hostMachine,
                trustContext = withAcl,
            )
        }

        // Fails closed when world-writable even under UPG.
        Files.setPosixFilePermissions(bin, perms0775 + PosixFilePermission.OTHERS_WRITE)
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageAttestation.verifyBinary(
                spec = specWithExtraDep,
                expectedUid = uid,
                expectedMachine = hostMachine,
                trustContext = trustedUpg,
            )
        }
    }

    @Test
    fun `two-arg Portals isolate requires nativeImage and Path A diagnostics include stderr tail and wrap-main hint`() {
        val noNativeErr =
            assertFailsWith<IllegalArgumentException> {
                Portals.isolate(DummyContract::class.java, PortalIsolateConfig.defaults())
            }
        assertTrue("PortalNativeImageSpec" in noNativeErr.message.orEmpty(), noNativeErr.message)

        val code32Msg =
            PortalDiagnosticMessages.formatStartupFailureMessage(
                isolationGroup = "native-math",
                primaryCause = IllegalStateException("native portal worker exited before emitting READY"),
                lines =
                    listOf(
                        "Failed to create the main Isolate.",
                        "Error code 32: UNKNOWN_STACK_BOUNDARIES",
                    ),
            )
        assertTrue("Failed to create the main Isolate." in code32Msg, code32Msg)
        assertTrue("Error code 32" in code32Msg, code32Msg)
        assertTrue("-Wl,--wrap=main" in code32Msg, code32Msg)
        assertTrue("META-INF/mazewall/native/portal_native_pthread_entry.c" in code32Msg, code32Msg)

        val attempt = StartupAttempt(endpoint = null, devEndpoint = null)
        val wrapped =
            wrapWorkerStartupFailure(
                failure = IllegalStateException("native portal worker exited before emitting READY"),
                attempt = attempt,
                isolationGroup = "native-math",
            )
        val startupEx = assertIs<PortalWorkerStartupException>(wrapped)
        assertTrue("native portal worker exited before emitting READY" in startupEx.message.orEmpty(), startupEx.message)
    }

    private fun compileAdapterJar(
        tempDir: Path,
        moduleName: String,
        jarFileName: String,
        isOpen: Boolean,
    ): Path {
        val srcDir = Files.createDirectories(tempDir.resolve("src-$jarFileName"))
        val outDir = Files.createDirectories(tempDir.resolve("out-$jarFileName"))
        val openKw = if (isOpen) "open " else ""
        val moduleInfo = srcDir.resolve("module-info.java")
        Files.writeString(moduleInfo, "${openKw}module $moduleName {}\n")
        val javac = checkNotNull(ToolProvider.getSystemJavaCompiler())
        assertEquals(0, javac.run(null, null, null, "-d", outDir.toString(), moduleInfo.toString()))
        val jarPath = tempDir.resolve(jarFileName)
        val manifest = Manifest().apply { mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0" }
        JarOutputStream(Files.newOutputStream(jarPath), manifest).use { jos ->
            jos.putNextEntry(JarEntry("module-info.class"))
            jos.write(Files.readAllBytes(outDir.resolve("module-info.class")))
            jos.closeEntry()
        }
        Files.setPosixFilePermissions(jarPath, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
        return jarPath
    }

    private fun buildSyntheticElf64(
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
                neededOffsets.forEach { add(1L to it) }
                add(5L to 0x2000L)
                add(10L to strtabBytes.size.toLong())
                add(0L to 0L)
            }
        val interpBytes = interpreter?.let { it.toByteArray(Charsets.US_ASCII) + byteArrayOf(0) } ?: ByteArray(0)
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

        writePhdr(1, strtabOffset, 0x2000L, strtabBytes.size.toLong())
        writePhdr(1, dynOffset, 0x1000L, dynSize)
        writePhdr(2, dynOffset, 0x1000L, dynSize)
        if (interpreter != null) {
            writePhdr(3, interpOffset, 0x3000L, interpBytes.size.toLong())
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
