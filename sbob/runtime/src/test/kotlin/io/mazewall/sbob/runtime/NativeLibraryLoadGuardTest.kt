package io.mazewall.sbob.runtime

import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.Sha256
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions

class NativeLibraryLoadGuardTest {
    @Test
    fun `policy fromProfile extracts bundled digests and startup or K1 flags`() {
        val sha = Sha256.hexUtf8("driver-v1")
        val profile =
            SbobJvmProfile(
                runtimeKind = RuntimeKind.HOTSPOT_AOT,
                subject =
                    SbobJvmProfile.Subject(
                        jarName = "orders.jar",
                        unsealedArchiveSha256 = "0".repeat(SHA_LEN),
                        canonicalContentSha256 = "0".repeat(SHA_LEN),
                        springBootVersion = "4.2.0",
                        startClass = "com/acme/App",
                        aotInitializer = "com/acme/AppInit",
                        analysisJdk = SbobJvmProfile.AnalysisJdk("25.0.5", "linux", "amd64"),
                    ),
                runtimeInvariants =
                    SbobJvmProfile.RuntimeInvariants(
                        allowedPackagingLayouts = listOf(PackagingLayout.FAT_JAR),
                    ),
                classUniverse =
                    SbobJvmProfile.ClassUniverse(
                        loaderDigestSha256 = "0".repeat(SHA_LEN),
                        allowlistSha256 = "0".repeat(SHA_LEN),
                        proxyAllowlistSha256 = "0".repeat(SHA_LEN),
                    ),
                nativeLibraries =
                    SbobJvmProfile.NativeLibraries(
                        startupScratchUnpack = true,
                        bundledLoadAllowed =
                            listOf(
                                SbobJvmProfile.BundledLibrary(
                                    entryPath = "META-INF/native/libdriver.so",
                                    sha256 = sha.uppercase(java.util.Locale.ROOT),
                                    jniSummaryCatalogId = "test-driver",
                                ),
                            ),
                    ),
                jdkModules = SbobJvmProfile.JdkModules(listOf("java.base"), listOf("java.base")),
                processEffects =
                    SbobJvmProfile.ProcessEffects(
                        required = listOf(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
                        absentAndDenied = emptyList(),
                        steadyStatePostStartupDrop = listOf(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
                    ),
            )

        val policy = NativeLibraryGuardPolicy.fromProfile(profile)
        assertEquals(setOf(sha), policy.allowedSha256)
        assertFalse(policy.denyAtStartup)
        assertTrue(policy.denyAfterStageK1)
    }

    @Test
    fun `verifyAndStagePath creates immutable 0700 dir and 0500 file preventing TOCTOU swaps`(
        @TempDir tempDir: Path,
    ) {
        val originalBytes = "ELF-valid-driver".toByteArray(StandardCharsets.UTF_8)
        val sha = Sha256.hex(originalBytes)
        val driver = Files.write(tempDir.resolve("libdriver.so"), originalBytes)
        val stagingParent = tempDir.resolve("stage-root")
        val evaluator =
            NativeLibraryGuardEvaluator(
                policy = NativeLibraryGuardPolicy(setOf(sha), denyAtStartup = false, denyAfterStageK1 = true),
                stagingRootParent = stagingParent,
            )

        val stagedPathStr = evaluator.verifyAndStagePath(driver.toString())
        val stagedPath = Path.of(stagedPathStr)
        assertNotEquals(driver.toAbsolutePath(), stagedPath)
        assertTrue(Files.exists(stagedPath))
        assertEquals(originalBytes.toList(), Files.readAllBytes(stagedPath).toList())
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(stagedPath.parent)))
        assertEquals("r-x------", PosixFilePermissions.toString(Files.getPosixFilePermissions(stagedPath)))

        // Mutating the untrusted source after staging must not alter the verified staged bytes,
        // and reloading the same digest returns the cached staged path.
        assertEquals(stagedPath, evaluator.verifyAndStagePath(driver))
        Files.writeString(driver, "TAMPERED-AFTER-VERIFY")
        assertEquals(originalBytes.toList(), Files.readAllBytes(stagedPath).toList())
        assertThrows<SecurityException> { evaluator.verifyAndStagePath(driver.toString()) }
    }

    @Test
    fun `verifyAndStagePath rejects symlinks directories empty files unauthorized digests and startup or K1 blocks`(
        @TempDir tempDir: Path,
    ) {
        val validBytes = "ELF-driver".toByteArray(StandardCharsets.UTF_8)
        val validSha = Sha256.hex(validBytes)
        val validFile = Files.write(tempDir.resolve("libvalid.so"), validBytes)
        val symlink = Files.createSymbolicLink(tempDir.resolve("link.so"), validFile)
        val dir = Files.createDirectory(tempDir.resolve("subdir"))
        val emptyFile = Files.write(tempDir.resolve("empty.so"), ByteArray(0))
        val badFile = Files.writeString(tempDir.resolve("evil.so"), "evil")

        val evaluator =
            NativeLibraryGuardEvaluator(
                policy = NativeLibraryGuardPolicy(setOf(validSha), denyAtStartup = false, denyAfterStageK1 = true),
                stagingRootParent = tempDir.resolve("stage"),
            )

        assertThrows<SecurityException> { evaluator.verifyAndStagePath("") }
        assertThrows<SecurityException> { evaluator.verifyAndStagePath(symlink) }
        assertThrows<SecurityException> { evaluator.verifyAndStagePath(dir) }
        assertThrows<SecurityException> { evaluator.verifyAndStagePath(emptyFile) }
        assertThrows<SecurityException> { evaluator.verifyAndStagePath(badFile) }

        assertFalse(evaluator.isSteadyState())
        evaluator.markSteadyState()
        assertTrue(evaluator.isSteadyState())
        assertThrows<SecurityException> { evaluator.verifyAndStagePath(validFile) }

        val denyStartupEval =
            NativeLibraryGuardEvaluator(
                policy = NativeLibraryGuardPolicy(setOf(validSha), denyAtStartup = true, denyAfterStageK1 = false),
            )
        assertThrows<SecurityException> { denyStartupEval.verifyAndStagePath(validFile) }
    }

    @Test
    fun `verifyLibraryName enforces allowlist prevents shadowing and permits real java home libs`(
        @TempDir tempDir: Path,
    ) {
        val goodBytes = "ELF-good-lib".toByteArray(StandardCharsets.UTF_8)
        val goodSha = Sha256.hex(goodBytes)
        val libDir = Files.createDirectory(tempDir.resolve("native-lib-path"))
        val mappedGoodName = System.mapLibraryName("good")
        Files.write(libDir.resolve(mappedGoodName), goodBytes)

        val shadowDir = Files.createDirectory(tempDir.resolve("shadow-lib-path"))
        val mappedShadowedName = System.mapLibraryName("net")
        Files.writeString(shadowDir.resolve(mappedShadowedName), "malicious-shadow-jdk-lib")

        val fakeJavaHome = Files.createDirectory(tempDir.resolve("fake-jdk"))
        val fakeJdkLib = Files.createDirectory(fakeJavaHome.resolve("lib"))
        Files.writeString(fakeJdkLib.resolve(System.mapLibraryName("jdkonly")), "real-jdk-lib")
        Files.writeString(fakeJdkLib.resolve(mappedShadowedName), "real-jdk-net")
        val externalSo = Files.writeString(tempDir.resolve("escaped.so"), "outside-jdk")
        Files.createSymbolicLink(fakeJdkLib.resolve(System.mapLibraryName("escaped")), externalSo)

        val evaluator =
            NativeLibraryGuardEvaluator(
                policy = NativeLibraryGuardPolicy(setOf(goodSha), denyAtStartup = false, denyAfterStageK1 = true),
                javaHome = fakeJavaHome,
                libraryPathEntries = listOf(shadowDir, libDir),
                stagingRootParent = tempDir.resolve("stage"),
            )

        val stagedGood = Path.of(evaluator.verifyLibraryName("good"))
        assertTrue(stagedGood.startsWith(tempDir.resolve("stage")))
        assertEquals("r-x------", PosixFilePermissions.toString(Files.getPosixFilePermissions(stagedGood)))
        assertEquals(goodBytes.toList(), Files.readAllBytes(stagedGood).toList())
        val expectedJdkOnly = fakeJdkLib.toRealPath().resolve(System.mapLibraryName("jdkonly")).toString()
        assertEquals(expectedJdkOnly, evaluator.verifyLibraryName("jdkonly"))
        // Including $JAVA_HOME/lib explicitly in java.library.path still allows JDK libs while keeping shadowDir rejected.
        val jdkInPathEval =
            NativeLibraryGuardEvaluator(
                policy = NativeLibraryGuardPolicy(setOf(goodSha), denyAtStartup = false, denyAfterStageK1 = true),
                javaHome = fakeJavaHome,
                libraryPathEntries = listOf(shadowDir, fakeJdkLib, libDir),
                stagingRootParent = tempDir.resolve("stage-jdk-in-path"),
            )
        assertEquals(expectedJdkOnly, jdkInPathEval.verifyLibraryName("jdkonly"))
        assertThrows<SecurityException> { jdkInPathEval.verifyLibraryName("net") }
        // Shadowed JDK lib in java.library.path must be rejected even though fakeJdkLib contains libnet.so.
        assertThrows<SecurityException> { evaluator.verifyLibraryName("net") }
        // Symlink inside $java.home/lib pointing outside JDK root must be rejected.
        assertThrows<SecurityException> { evaluator.verifyLibraryName("escaped") }
        assertThrows<SecurityException> { evaluator.verifyLibraryName("unknown") }
        assertThrows<SecurityException> { evaluator.verifyLibraryName("../evil") }
        assertThrows<SecurityException> { evaluator.verifyLibraryName(" ") }

        // Explicit path passed to verifyLibraryName (SymbolLookup.libraryLookup(String, Arena)) delegates to staging.
        val goodExplicit = libDir.resolve(mappedGoodName)
        val stagedExplicit = evaluator.verifyLibraryName(goodExplicit.toString())
        assertTrue(Files.exists(Path.of(stagedExplicit)))
        assertNotEquals(goodExplicit.toString(), stagedExplicit)

        // Mutating the java.library.path file after staging must not alter staged bytes, and reload fails closed.
        Files.writeString(goodExplicit, "TAMPERED-IN-LIBRARY-PATH")
        assertEquals(goodBytes.toList(), Files.readAllBytes(stagedGood).toList())
        assertThrows<SecurityException> { evaluator.verifyLibraryName("good") }
    }

    @Test
    fun `singleton NativeLibraryLoadGuard enforces one-shot installation and immutable lifecycle`(
        @TempDir tempDir: Path,
    ) {
        val libBytes = "ELF-singleton".toByteArray(StandardCharsets.UTF_8)
        val sha = Sha256.hex(libBytes)
        val validSo = Files.write(tempDir.resolve("libsingleton.so"), libBytes)

        assertFalse(NativeLibraryLoadGuard.isInstalled())
        // Passthrough before install():
        assertEquals(validSo, NativeLibraryLoadGuard.guardPath(validSo))
        assertEquals("jdklib", NativeLibraryLoadGuard.guardLibraryName("jdklib"))

        NativeLibraryLoadGuard.install(
            NativeLibraryGuardPolicy(setOf(sha), denyAtStartup = false, denyAfterStageK1 = true),
        )
        assertTrue(NativeLibraryLoadGuard.isInstalled())

        // Second install must fail closed.
        assertThrows<IllegalStateException> {
            NativeLibraryLoadGuard.install(NativeLibraryGuardPolicy(emptySet(), denyAtStartup = true, denyAfterStageK1 = true))
        }

        val staged = Path.of(NativeLibraryLoadGuard.guardPath(validSo.toString()))
        assertTrue(Files.exists(staged))
        assertNotEquals(validSo, staged)

        NativeLibraryLoadGuard.markSteadyState()
        assertThrows<SecurityException> { NativeLibraryLoadGuard.guardPath(validSo) }
        assertThrows<SecurityException> { NativeLibraryLoadGuard.guardLibraryName("java") }
    }

    @Test
    fun `verifyAndStagePath preserves safe basenames per digest and falls back for unsafe names`(
        @TempDir tempDir: Path,
    ) {
        val nettyBytes = "ELF-netty-epoll".toByteArray(StandardCharsets.UTF_8)
        val nettySha = Sha256.hex(nettyBytes)
        val nettyFile = Files.write(tempDir.resolve("libnetty_transport_native_epoll_x86_64.so"), nettyBytes)
        val unsafeBytes = "ELF-unsafe-name".toByteArray(StandardCharsets.UTF_8)
        val unsafeSha = Sha256.hex(unsafeBytes)
        val unsafeFile = Files.write(tempDir.resolve(".hidden bad.so"), unsafeBytes)
        val evaluator =
            NativeLibraryGuardEvaluator(
                policy = NativeLibraryGuardPolicy(setOf(nettySha, unsafeSha), denyAtStartup = false, denyAfterStageK1 = true),
                stagingRootParent = tempDir.resolve("stage-names"),
            )

        val stagedNetty = Path.of(evaluator.verifyAndStagePath(nettyFile.toString()))
        assertEquals("libnetty_transport_native_epoll_x86_64.so", stagedNetty.fileName.toString())
        assertEquals("lib-$nettySha", stagedNetty.parent.fileName.toString())
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(stagedNetty.parent)))
        assertEquals("r-x------", PosixFilePermissions.toString(Files.getPosixFilePermissions(stagedNetty)))

        val stagedUnsafe = Path.of(evaluator.verifyAndStagePath(unsafeFile.toString()))
        assertEquals("lib-$unsafeSha.so", stagedUnsafe.fileName.toString())
        assertEquals("lib-$unsafeSha", stagedUnsafe.parent.fileName.toString())
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(stagedUnsafe.parent)))
        assertEquals("r-x------", PosixFilePermissions.toString(Files.getPosixFilePermissions(stagedUnsafe)))
    }

    private companion object {
        const val SHA_LEN: Int = 64
    }
}
