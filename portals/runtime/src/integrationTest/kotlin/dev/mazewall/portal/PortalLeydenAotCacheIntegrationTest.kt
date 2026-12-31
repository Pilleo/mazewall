package dev.mazewall.portal

import dev.mazewall.portal.internal.AotCacheAttestationRecord
import dev.mazewall.portal.internal.PortalAotCacheAttestation
import dev.mazewall.portal.internal.PortalPreExecLauncher
import dev.mazewall.portal.spi.FileIdentity
import dev.mazewall.portal.spi.PortalMeasurementBudget
import dev.mazewall.portal.spi.PortalStartupDescriptors
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.PortalWorkerLaunchSecurity
import dev.mazewall.portal.spi.VerifiedBundleReceipt
import dev.mazewall.portal.spi.WorkerBundleIntegrity
import dev.mazewall.portal.spi.WorkerBundleMaterializer
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.HexFormat
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class PortalLeydenAotCacheIntegrationTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `single-pass bundle verification reuses receipt without re-hashing archive or jars`() {
        val bundle = tempDir.resolve("worker-bundle.zip")
        val jarPayload = "fake-worker-jar-bytes".toByteArray(Charsets.UTF_8)
        ZipOutputStream(Files.newOutputStream(bundle)).use { zip ->
            zip.putNextEntry(ZipEntry("lib/worker.jar"))
            zip.write(jarPayload)
            zip.closeEntry()
        }
        val bundleDigest = sha256(Files.readAllBytes(bundle))
        val artifact = PortalWorkerArtifact(bundle, bundleDigest)
        val cacheDir = tempDir.resolve("cache")
        val materialized = WorkerBundleMaterializer.materialize(artifact, cacheDir)
        val classpath = materialized.classpath.joinToString(File.pathSeparator) { it.toString() }

        val budget = PortalMeasurementBudget()
        val receipt = WorkerBundleMaterializer.verifyLaunch(artifact, classpath, budget)
        val expectedBundleId = requireNotNull(FileIdentity.read(bundle))
        assertEquals(expectedBundleId.dev, receipt.sourceDev)
        assertEquals(expectedBundleId.ino, receipt.sourceIno)
        assertEquals(bundleDigest, receipt.sourceSha256)
        assertEquals(1, receipt.entryDigestsByPath.size)

        val expectedGen =
            PortalWorkerGeneration.capture(
                classpath = classpath,
                bundle = bundle,
                manifests = emptyList(),
                expectedArtifactDigest = bundleDigest,
                budget = PortalMeasurementBudget(),
            )
        val receiptGen =
            PortalWorkerGeneration.capture(
                classpath = classpath,
                bundle = bundle,
                manifests = emptyList(),
                expectedArtifactDigest = bundleDigest,
                budget = PortalMeasurementBudget(),
                verifiedReceipt = receipt,
            )
        assertEquals(expectedGen, receiptGen)

        // Mutating the cached digest without touching the file on disk proves capture reused the receipt
        // instead of re-reading/re-hashing the archive or extracted JARs.
        val jarPath = materialized.classpath
            .single()
            .toAbsolutePath()
            .normalize()
        val tamperedReceipt =
            receipt.copy(
                entryDigestsByPath = mapOf(jarPath to "0".repeat(64)),
            )
        val reusedGen =
            PortalWorkerGeneration.capture(
                classpath = classpath,
                bundle = bundle,
                manifests = emptyList(),
                expectedArtifactDigest = bundleDigest,
                budget = PortalMeasurementBudget(),
                verifiedReceipt = tamperedReceipt,
            )
        assertTrue(reusedGen.inputs != expectedGen.inputs)

        // Replacing the bundle inode after verifyLaunch must fail closed.
        val replacement = tempDir.resolve("worker-bundle-replaced.zip")
        Files.copy(bundle, replacement)
        Files.delete(bundle)
        Files.move(replacement, bundle)
        assertThrows(IllegalArgumentException::class.java) {
            PortalWorkerGeneration.capture(
                classpath = classpath,
                bundle = bundle,
                manifests = emptyList(),
                expectedArtifactDigest = bundleDigest,
                budget = PortalMeasurementBudget(),
                verifiedReceipt = receipt,
            )
        }
    }

    @Test
    fun `valid 0400 uid-owned aot cache and matching attestation are accepted and wired into launch args`() {
        val bundleSha = "a".repeat(64)
        val vmVersion = System.getProperty("java.vm.version")
        val aotFile = tempDir.resolve("worker.aot")
        val payload = "simulated-leyden-aot-cache".toByteArray(Charsets.UTF_8)
        Files.write(aotFile, payload)
        Files.setPosixFilePermissions(aotFile, PosixFilePermissions.fromString("r--------"))

        val identity = requireNotNull(FileIdentity.read(aotFile))
        val attestFile = PortalAotCacheAttestation.attestationPathFor(aotFile)
        val record =
            AotCacheAttestationRecord(
                bundleSha256 = bundleSha,
                javaVmVersion = vmVersion,
                stDev = identity.dev,
                stIno = identity.ino,
                aotSha256 = sha256(payload),
            )
        Files.writeString(attestFile, PortalAotCacheAttestation.formatAttestation(record))
        Files.setPosixFilePermissions(attestFile, PosixFilePermissions.fromString("r--------"))

        val verified = PortalAotCacheAttestation.verifyAndPin(aotFile, bundleSha, vmVersion)
        assertEquals(aotFile.toRealPath(), verified.path)
        assertEquals(identity.dev, verified.dev)
        assertEquals(identity.ino, verified.ino)
        assertEquals(sha256(payload), verified.sha256)

        val readOnlyPaths =
            PortalPreExecLauncher.resolvePreExecReadOnlyPaths(
                workerClasspath = "",
                verifiedAotCache = verified,
            )
        assertTrue(verified.path in readOnlyPaths)

        val jvmArgs =
            PortalPreExecLauncher.buildPreExecJvmArgs(
                extraJvmArgs = listOf("-Dfoo=bar"),
                defaultActiveProcessors = 2,
                verifiedAotCache = verified,
            )
        assertTrue("-XX:AOTCache=${verified.path}" in jvmArgs)
    }

    @Test
    fun `tampered bytes wrong mode symlink and mismatched attestation bindings are rejected`() {
        val bundleSha = "b".repeat(64)
        val vmVersion = System.getProperty("java.vm.version")
        val aotFile = tempDir.resolve("worker-check.aot")
        val payload = "original-aot-bytes".toByteArray(Charsets.UTF_8)
        Files.write(aotFile, payload)
        val identity = requireNotNull(FileIdentity.read(aotFile))
        val attestFile = PortalAotCacheAttestation.attestationPathFor(aotFile)

        fun writeAttest(
            bundleDigest: String = bundleSha,
            javaVmVersion: String = vmVersion,
            aotDigest: String = sha256(payload),
        ) {
            if (Files.exists(attestFile)) {
                Files.setPosixFilePermissions(attestFile, PosixFilePermissions.fromString("rw-------"))
            }
            Files.writeString(
                attestFile,
                PortalAotCacheAttestation.formatAttestation(
                    AotCacheAttestationRecord(
                        bundleSha256 = bundleDigest,
                        javaVmVersion = javaVmVersion,
                        stDev = identity.dev,
                        stIno = identity.ino,
                        aotSha256 = aotDigest,
                    ),
                ),
            )
            Files.setPosixFilePermissions(attestFile, PosixFilePermissions.fromString("r--------"))
        }

        // Wrong permissions (0644)
        Files.setPosixFilePermissions(aotFile, PosixFilePermissions.fromString("rw-r--r--"))
        writeAttest()
        assertThrows(IllegalArgumentException::class.java) {
            PortalAotCacheAttestation.verifyAndPin(aotFile, bundleSha, vmVersion)
        }

        // Fix mode to 0400, verify tampered SHA-256 rejected
        Files.setPosixFilePermissions(aotFile, PosixFilePermissions.fromString("r--------"))
        writeAttest(aotDigest = "f".repeat(64))
        assertThrows(IllegalArgumentException::class.java) {
            PortalAotCacheAttestation.verifyAndPin(aotFile, bundleSha, vmVersion)
        }

        // Mismatched java.vm.version
        writeAttest(javaVmVersion = "25.0.0-mismatch")
        assertThrows(IllegalArgumentException::class.java) {
            PortalAotCacheAttestation.verifyAndPin(aotFile, bundleSha, vmVersion)
        }

        // Mismatched bundleSha256
        writeAttest(bundleDigest = "c".repeat(64))
        assertThrows(IllegalArgumentException::class.java) {
            PortalAotCacheAttestation.verifyAndPin(aotFile, bundleSha, vmVersion)
        }

        // Symlink rejected
        val symlink = tempDir.resolve("worker-link.aot")
        Files.createSymbolicLink(symlink, aotFile)
        assertThrows(IllegalArgumentException::class.java) {
            PortalAotCacheAttestation.verifyAndPin(symlink, bundleSha, vmVersion, attestationPath = attestFile)
        }
    }

    @Test
    fun `user-supplied AOTCache flag in extraJvmArgs is still rejected`() {
        assertThrows(IllegalArgumentException::class.java) {
            PortalPreExecLauncher.buildPreExecJvmArgs(listOf("-XX:AOTCache=/tmp/evil.aot"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalWorkerLaunchSecurity.validateWorkerJvmArgs(listOf("-XX:SharedArchiveConfigFile=/tmp/evil.cfg"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalWorkerLaunchSecurity.validateWorkerJvmArgs(listOf("-XX:AOTCache=/tmp/evil.aot"))
        }
    }

    @Test
    fun `aot attestation rejects foreign uid special mode bits hardlinks directories and bad sidecars`() {
        val bundleSha = "d".repeat(64)
        val vmVersion = System.getProperty("java.vm.version")
        val aotFile = tempDir.resolve("worker-strict.aot")
        val payload = "strict-aot-bytes".toByteArray(Charsets.UTF_8)
        Files.write(aotFile, payload)
        Files.setPosixFilePermissions(aotFile, PosixFilePermissions.fromString("r--------"))
        val identity = requireNotNull(FileIdentity.read(aotFile))
        val aotDigest = sha256(payload)
        val attestFile = PortalAotCacheAttestation.attestationPathFor(aotFile)

        fun writeRawAttest(
            content: String,
            perms: String = "r--------",
        ) {
            if (Files.exists(attestFile)) {
                Files.setPosixFilePermissions(attestFile, PosixFilePermissions.fromString("rw-------"))
            }
            Files.writeString(attestFile, content)
            Files.setPosixFilePermissions(attestFile, PosixFilePermissions.fromString(perms))
        }

        val validContent =
            PortalAotCacheAttestation.formatAttestation(
                AotCacheAttestationRecord(bundleSha, vmVersion, identity.dev, identity.ino, aotDigest),
            )
        writeRawAttest(validContent)

        // Foreign owner UID
        val foreignUid = PortalAotCacheAttestation.currentEffectiveUid() + 1L
        assertThrows(IllegalArgumentException::class.java) {
            PortalAotCacheAttestation.verifyAndPin(aotFile, bundleSha, vmVersion, expectedUid = foreignUid)
        }

        // Special mode bits (sticky 01400, setuid 04400)
        for (octal in listOf("1400", "4400")) {
            val chmod = ProcessBuilder("chmod", octal, aotFile.toString()).start()
            assertEquals(0, chmod.waitFor())
            assertThrows(IllegalArgumentException::class.java) {
                PortalAotCacheAttestation.verifyAndPin(aotFile, bundleSha, vmVersion)
            }
        }
        val restore = ProcessBuilder("chmod", "0400", aotFile.toString()).start()
        assertEquals(0, restore.waitFor())

        // Sidecar wrong mode
        writeRawAttest(validContent, perms = "rw-r--r--")
        assertThrows(IllegalArgumentException::class.java) {
            PortalAotCacheAttestation.verifyAndPin(aotFile, bundleSha, vmVersion)
        }

        // Sidecar symlink
        val sidecarLink = tempDir.resolve("sidecar-link.attest")
        Files.createSymbolicLink(sidecarLink, attestFile)
        assertThrows(IllegalArgumentException::class.java) {
            PortalAotCacheAttestation.verifyAndPin(aotFile, bundleSha, vmVersion, attestationPath = sidecarLink)
        }

        // Sidecar oversized (> 4096 bytes)
        writeRawAttest(validContent + "x".repeat(PortalAotCacheAttestation.MAX_ATTESTATION_BYTES))
        assertThrows(IllegalArgumentException::class.java) {
            PortalAotCacheAttestation.verifyAndPin(aotFile, bundleSha, vmVersion)
        }

        // Malformed, unknown, duplicate, missing keys, non-canonical stDev/stIno
        val badSidecars =
            listOf(
                "not-a-key-value-line\n",
                validContent + "extraKey=value\n",
                validContent + "bundleSha256=$bundleSha\n",
                "bundleSha256=$bundleSha\njavaVmVersion=$vmVersion\n",
                PortalAotCacheAttestation.formatAttestation(
                    AotCacheAttestationRecord(bundleSha, vmVersion, identity.dev + 1L, identity.ino, aotDigest),
                ),
                PortalAotCacheAttestation.formatAttestation(
                    AotCacheAttestationRecord(bundleSha, vmVersion, identity.dev, identity.ino + 1L, aotDigest),
                ),
                validContent.replace("stDev=${identity.dev}", "stDev=+${identity.dev}"),
                validContent.replace("stIno=${identity.ino}", "stIno=-${identity.ino}"),
            )
        for (bad in badSidecars) {
            writeRawAttest(bad)
            assertThrows(IllegalArgumentException::class.java) {
                PortalAotCacheAttestation.verifyAndPin(aotFile, bundleSha, vmVersion)
            }
        }

        // Hardlink (nlink > 1)
        writeRawAttest(validContent)
        val hardlink = tempDir.resolve("worker-strict-hardlink.aot")
        Files.createLink(hardlink, aotFile)
        assertThrows(IllegalArgumentException::class.java) {
            PortalAotCacheAttestation.verifyAndPin(aotFile, bundleSha, vmVersion)
        }
        Files.delete(hardlink)

        // Non-regular file (directory)
        val dirAot = tempDir.resolve("worker-dir.aot")
        Files.createDirectory(dirAot)
        Files.setPosixFilePermissions(dirAot, PosixFilePermissions.fromString("r--------"))
        assertThrows(IllegalArgumentException::class.java) {
            PortalAotCacheAttestation.verifyAndPin(dirAot, bundleSha, vmVersion, attestationPath = attestFile)
        }
    }

    @Test
    fun `startup descriptors pins verified aot cache identity directly`() {
        val pinned = PortalDescriptorIdentity(device = 42L, inode = 9001L)
        val bootstrap = PortalStartupDescriptors.bootstrapFiles(classpathString = "", workerBundle = null, aotIdentity = pinned)
        assertTrue(pinned in bootstrap)
    }

    @Test
    fun `pre-exec launcher pins verified aot cache via fstat even with inherited environment`() {
        val privateDir = Files.createDirectory(tempDir.resolve("aot-pin"), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        val aotFile = Files.writeString(privateDir.resolve("worker.aot"), "not-a-real-aot-archive")
        Files.setPosixFilePermissions(aotFile, PosixFilePermissions.fromString("r--------"))
        val realAot = aotFile.toRealPath()
        val id = requireNotNull(FileIdentity.read(realAot))
        val mismatched =
            dev.mazewall.portal.internal.VerifiedAotCache(
                path = realAot,
                dev = id.dev,
                ino = id.ino + 1L,
                sha256 = sha256(Files.readAllBytes(realAot)),
            )
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java")
        val spec =
            dev.mazewall.platform.process.JvmChildSpec(
                mainClass = "nonexistent.Main",
                mainArgs = emptyList(),
                maxHeap = "32m",
                modulePath = listOf(realAot),
                nativeAccessModules = listOf("dev.mazewall.platform"),
                mainModule = "dev.mazewall.portal.worker",
            )
        val preparation = PortalLaunchProfile.inheritedEnvironment().preparation
        assertThrows(IllegalArgumentException::class.java) {
            PortalPreExecLauncher.startPreExecDirectWorker(
                spec = spec,
                preparation = preparation,
                workerBundle = null,
                logNewExec = false,
                verifiedAotCache = mismatched,
            )
        }
        assertTrue(javaBin.toFile().exists())
    }

    @Test
    fun `verified bundle receipt rejects missing entry identities and source identity mismatch`() {
        val bundle = tempDir.resolve("receipt-check.zip")
        ZipOutputStream(Files.newOutputStream(bundle)).use { zip ->
            zip.putNextEntry(ZipEntry("lib/worker.jar"))
            zip.write("jar".toByteArray(Charsets.UTF_8))
            zip.closeEntry()
        }
        val digest = sha256(Files.readAllBytes(bundle))
        val artifact = PortalWorkerArtifact(bundle, digest)
        val cacheDir = tempDir.resolve("receipt-cache")
        val materialized = WorkerBundleMaterializer.materialize(artifact, cacheDir)
        val jarPath = materialized.classpath
            .single()
            .toAbsolutePath()
            .normalize()
        val id = requireNotNull(FileIdentity.read(bundle))

        assertThrows(IllegalArgumentException::class.java) {
            VerifiedBundleReceipt(
                sourcePath = bundle,
                sourceDev = id.dev,
                sourceIno = id.ino,
                sourceSha256 = digest,
                entryDigestsByPath = mapOf(jarPath to "0".repeat(64)),
                entryIdentitiesByPath = emptyMap(),
            )
        }

        assertThrows(IllegalArgumentException::class.java) {
            WorkerBundleIntegrity.verify(
                source = bundle,
                directory = materialized.directory,
                classpath = materialized.classpath,
                budget = PortalMeasurementBudget(),
                expectedSourceIdentity = FileIdentity(dev = id.dev, ino = id.ino + 1L),
            )
        }
    }

    private fun sha256(bytes: ByteArray): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)).lowercase(Locale.ROOT)
}
