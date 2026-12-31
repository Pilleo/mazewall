@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal

import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.portal.internal.CrossPlatformDevEndpoint
import dev.mazewall.portal.internal.PortalWorkerModulePath
import dev.mazewall.portal.spi.PortalClasspathModules
import dev.mazewall.portal.spi.PortalClasspathSnapshots
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PosixPathTrust
import dev.mazewall.portal.spi.VerifiedWorkerCache
import dev.mazewall.portal.spi.schema.BoundaryTypes
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.blob
import dev.mazewall.portal.wire.portalBlob
import dev.mazewall.portal.wire.withAuxiliaryFdBudget
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.ModuleAttribute
import java.lang.classfile.attribute.ModulePackagesAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ModuleDesc
import java.lang.constant.PackageDesc
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.time.YearMonth
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import javax.tools.ToolProvider

@Execution(ExecutionMode.SAME_THREAD)
internal class PortalV41HardeningAndDiagnosticsTest {
    @Test
    fun `partial-Shade uber-JAR keeping trusted module-info fails closed with accurate Remediation 3`(
        @TempDir tempDir: Path,
    ) {
        val partialWithPkgAttr =
            buildPartialShadeJar(
                target = tempDir.resolve("partial-shade-attr.jar"),
                moduleName = "dev.mazewall.portal.runtime",
                declaredPackages = listOf("dev.mazewall.portal", "lab.uber"),
                extraClassEntries = listOf("dev/mazewall/portal/Portals.class", "lab/uber/App.class"),
            )
        val partialWithoutPkgAttr =
            buildPartialShadeJar(
                target = tempDir.resolve("partial-shade-zip.jar"),
                moduleName = "dev.mazewall.portal.runtime",
                declaredPackages = emptyList(),
                extraClassEntries = listOf("lab/uber/HiddenShade.class"),
            )
        val crossModulePlatform =
            buildPartialShadeJar(
                target = tempDir.resolve("cross-module-platform.jar"),
                moduleName = "dev.mazewall.platform",
                declaredPackages = listOf("dev.mazewall.platform", "dev.mazewall.ffi.enforcer"),
                extraClassEntries = listOf("dev/mazewall/ffi/enforcer/Leaked.class"),
            )
        val contaminatedKotlin =
            buildPartialShadeJar(
                target = tempDir.resolve("contaminated-kotlin.jar"),
                moduleName = "kotlin.stdlib",
                declaredPackages = listOf("kotlin", "com.evil"),
                extraClassEntries = listOf("com/evil/Backdoor.class"),
            )

        for (badJar in listOf(partialWithPkgAttr, partialWithoutPkgAttr, crossModulePlatform, contaminatedKotlin)) {
            assertNull(PortalClasspathSnapshots.readTrustedModuleName(badJar), "must not trust partial-Shade JAR: $badJar")
            assertNull(PortalWorkerModulePath.partitionOrNull(listOf(badJar)), "partitionOrNull must reject partial-Shade JAR: $badJar")

            val failure =
                assertThrows(IllegalArgumentException::class.java) {
                    PortalClasspath.resolve(
                        contract = SamplePortalContract::class.java,
                        configured = listOf(badJar),
                        cacheDirectory = tempDir.resolve("cache-${badJar.fileName}"),
                    )
                }
            val msg = failure.message.orEmpty()
            assertTrue(msg.contains("Merged Shadow/Shade uber-JAR"), msg)
            assertTrue(msg.contains("unexpected foreign package(s):"), msg)
            assertTrue(msg.contains("exclude Mazewall runtime artifacts"), msg)
            assertFalse(msg.contains("relocation", ignoreCase = true), "Remediation (3) must not suggest relocation: $msg")
            assertTrue(msg.contains("--module-path <mods>"), msg)
            assertTrue(msg.contains("--add-modules dev.mazewall.portal.runtime,dev.mazewall.portal.worker"), msg)
            assertTrue(msg.contains("--enable-native-access=dev.mazewall.platform,dev.mazewall.enforcer"), msg)
        }

        // Partial-Shade JAR hidden inside Spring Boot BOOT-INF/lib must also fail closed.
        val bootFatJar = tempDir.resolve("poisoned-boot.jar")
        ZipOutputStream(Files.newOutputStream(bootFatJar)).use { out ->
            out.putNextEntry(ZipEntry("META-INF/MANIFEST.MF"))
            out.write("Manifest-Version: 1.0\r\n\r\n".toByteArray(Charsets.UTF_8))
            out.closeEntry()
            out.putNextEntry(ZipEntry("BOOT-INF/lib/portals-runtime-shaded.jar"))
            out.write(Files.readAllBytes(partialWithPkgAttr))
            out.closeEntry()
        }
        val bootFailure =
            assertThrows(IllegalArgumentException::class.java) {
                PortalClasspath.resolve(
                    contract = SamplePortalContract::class.java,
                    configured = listOf(bootFatJar),
                    cacheDirectory = tempDir.resolve("cache-boot"),
                )
            }
        assertTrue(bootFailure.message.orEmpty().contains("Merged Shadow/Shade uber-JAR"), bootFailure.message)
        assertTrue(bootFailure.message.orEmpty().contains("lab.uber"), bootFailure.message)

        // Truncated ZIP scan cap and unreadable archive must fail closed (never leave foreign list empty).
        val truncatedForeign =
            PortalClasspathModules.findForeignPackagesForTrustedModule(
                jarPath = partialWithoutPkgAttr,
                moduleName = "dev.mazewall.portal.runtime",
                maxZipEntries = 2,
            )
        assertTrue(truncatedForeign.any { it.startsWith("<scan-limit-exceeded:") }, "expected scan-limit marker: $truncatedForeign")

        val corruptJar = Files.writeString(tempDir.resolve("corrupt-runtime.jar"), "not-a-zip")
        val unreadableForeign =
            PortalClasspathModules.findForeignPackagesForTrustedModule(
                jarPath = corruptJar,
                moduleName = "dev.mazewall.portal.runtime",
                descriptor = null,
            )
        assertTrue("<unreadable-archive>" in unreadableForeign, "expected unreadable marker: $unreadableForeign")
        assertNull(PortalClasspathSnapshots.readTrustedModuleName(corruptJar))
    }

    @Test
    fun `non-Boot resolve applies uniform guestJarAllowlist and worker-deps without forwarding unlisted JARs`(
        @TempDir tempDir: Path,
    ) {
        val contractDir = Files.createDirectories(tempDir.resolve("app/target/classes"))
        compileJavaSources(
            contractDir,
            mapOf(
                "nonboot.demo.NonBootContract" to
                    """
                    package nonboot.demo;
                    public interface NonBootContract { String ping(String v); }
                    """.trimIndent(),
            ),
        )
        val workerDepsFile = contractDir.resolve(PortalClasspath.WORKER_DEPS_RESOURCE)
        Files.createDirectories(workerDepsFile.parent)
        Files.writeString(workerDepsFile, "helper-1.2.jar\n")

        val libDir = Files.createDirectories(tempDir.resolve("lib"))
        val pdfboxJar = writePlainJar(libDir.resolve("pdfbox-3.0.4.jar"), "org/apache/pdfbox/PdfBox.txt", "pdf")
        val helperJar = writePlainJar(libDir.resolve("helper-1.2.jar"), "com/example/Helper.txt", "helper")
        val secretHostJar = writePlainJar(libDir.resolve("secret-host-9.9.jar"), "com/example/Secret.txt", "secret")
        val runtimeModules = discoverOrSynthesizeRuntimeModules(tempDir.resolve("synthetic-modules"))

        URLClassLoader(
            arrayOf(
                contractDir.toUri().toURL(),
                pdfboxJar.toUri().toURL(),
                helperJar.toUri().toURL(),
                secretHostJar.toUri().toURL(),
            ),
            PortalV41HardeningAndDiagnosticsTest::class.java.classLoader,
        ).use { loader ->
            val contractClass = loader.loadClass("nonboot.demo.NonBootContract")
            val resolved =
                PortalClasspath.resolve(
                    contract = contractClass,
                    configured = runtimeModules,
                    cacheDirectory = tempDir.resolve("cache"),
                    guestJarAllowlist = setOf("pdfbox-"),
                )
            val guestNames = resolved.guestClasspath.map { it.fileName.toString() }
            assertTrue("pdfbox-3.0.4.jar" in guestNames, "expected pdfbox-3.0.4.jar via guestJarAllowlist: $guestNames")
            assertTrue("helper-1.2.jar" in guestNames, "expected helper-1.2.jar via worker-deps.txt: $guestNames")
            assertFalse("secret-host-9.9.jar" in guestNames, "un-allowlisted host JAR leaked to guestClasspath: $guestNames")
        }
    }

    @Test
    fun `resolve locates multi-module impl in exploded dir and JAR without host classloading and covers Maven IntelliJ Gradle siblings`(
        @TempDir tempDir: Path,
    ) {
        val markerProp = "mazewall.test.v41.clinit.marker"
        System.clearProperty(markerProp)
        val runtimeModules = discoverOrSynthesizeRuntimeModules(tempDir.resolve("synthetic-modules"))

        // 1. Multi-module Maven: api/target/classes (contract) + impl/target/classes (impl + worker-deps.txt) + impl/target/test-classes
        val apiClasses = Files.createDirectories(tempDir.resolve("api/target/classes"))
        val implClasses = Files.createDirectories(tempDir.resolve("impl/target/classes"))
        val implTestClasses = Files.createDirectories(tempDir.resolve("impl/target/test-classes"))
        compileJavaSources(
            apiClasses,
            mapOf(
                "multimod.api.MultiModContract" to
                    """
                    package multimod.api;
                    public interface MultiModContract { String run(String v); }
                    """.trimIndent(),
            ),
        )
        compileJavaSources(
            implClasses,
            mapOf(
                "multimod.impl.ExplosiveImpl" to
                    """
                    package multimod.impl;
                    import multimod.api.MultiModContract;
                    public final class ExplosiveImpl implements MultiModContract {
                        static {
                            System.setProperty("$markerProp", "HOST_CLINIT_RAN");
                            if (Boolean.parseBoolean("true")) {
                                throw new AssertionError("host must never load or initialize implementation class");
                            }
                        }
                        @Override public String run(String v) { return v; }
                    }
                    """.trimIndent(),
            ),
            extraClasspath = listOf(apiClasses),
        )
        val implWorkerDeps = implClasses.resolve(PortalClasspath.WORKER_DEPS_RESOURCE)
        Files.createDirectories(implWorkerDeps.parent)
        Files.writeString(implWorkerDeps, "impl-dep-\n")
        Files.writeString(implTestClasses.resolve("maven-test-sibling.txt"), "from-test-classes")
        val implDepJar = writePlainJar(tempDir.resolve("impl-dep-2.0.jar"), "dep/Marker.txt", "dep")
        val unlistedJar = writePlainJar(tempDir.resolve("unlisted-host-1.0.jar"), "host/Only.txt", "no")

        URLClassLoader(
            arrayOf(
                apiClasses.toUri().toURL(),
                implClasses.toUri().toURL(),
                implDepJar.toUri().toURL(),
                unlistedJar.toUri().toURL(),
            ),
            PortalV41HardeningAndDiagnosticsTest::class.java.classLoader,
        ).use { loader ->
            val contractClass = loader.loadClass("multimod.api.MultiModContract")
            val resolved =
                PortalClasspath.resolve(
                    contract = contractClass,
                    configured = runtimeModules,
                    cacheDirectory = tempDir.resolve("cache-maven-dir"),
                    implementationClassName = "multimod.impl.ExplosiveImpl",
                )
            assertNull(System.getProperty(markerProp), "implementation <clinit> must never execute in host JVM")
            val allEntries = collectJarEntries(resolved.guestClasspath)
            assertTrue("multimod/api/MultiModContract.class" in allEntries, "missing api class: $allEntries")
            assertTrue("multimod/impl/ExplosiveImpl.class" in allEntries, "missing impl class: $allEntries")
            assertTrue("maven-test-sibling.txt" in allEntries, "missing Maven target/test-classes sibling: $allEntries")
            assertTrue("dep/Marker.txt" in allEntries, "missing impl-dep discovered via impl worker-deps.txt: $allEntries")
            assertFalse("host/Only.txt" in allEntries, "unlisted host JAR must not be included: $allEntries")
        }

        // 2. Impl packaged in a separate JAR on classpath (not listed in configured or allowlist)
        val implJar = zipDirectoryToJar(implClasses, tempDir.resolve("separate-impl-1.0.jar"))
        URLClassLoader(
            arrayOf(apiClasses.toUri().toURL(), implJar.toUri().toURL()),
            PortalV41HardeningAndDiagnosticsTest::class.java.classLoader,
        ).use { loader ->
            val contractClass = loader.loadClass("multimod.api.MultiModContract")
            val resolved =
                PortalClasspath.resolve(
                    contract = contractClass,
                    configured = runtimeModules,
                    cacheDirectory = tempDir.resolve("cache-maven-jar"),
                    implementationClassName = "multimod.impl.ExplosiveImpl",
                )
            assertNull(System.getProperty(markerProp), "implementation <clinit> must never execute in host JVM")
            assertTrue(implJar.toRealPath() in resolved.guestClasspath.map { it.toRealPath() })
        }

        // 3. IntelliJ out/production/<mod> <-> out/test/<mod> and Gradle main <-> test siblings
        val ijProd = Files.createDirectories(tempDir.resolve("ij/out/production/mymod"))
        val ijTest = Files.createDirectories(tempDir.resolve("ij/out/test/mymod"))
        compileJavaSources(
            ijProd,
            mapOf("ij.demo.IjContract" to "package ij.demo; public interface IjContract { String ok(); }"),
        )
        Files.writeString(ijTest.resolve("ij-test-marker.txt"), "ij-test")
        URLClassLoader(arrayOf(ijProd.toUri().toURL()), PortalV41HardeningAndDiagnosticsTest::class.java.classLoader).use { loader ->
            val resolved =
                PortalClasspath.resolve(
                    contract = loader.loadClass("ij.demo.IjContract"),
                    configured = runtimeModules,
                    cacheDirectory = tempDir.resolve("cache-ij"),
                )
            assertTrue("ij-test-marker.txt" in collectJarEntries(resolved.guestClasspath))
        }

        val gradleBuild = Files.createDirectories(tempDir.resolve("gradle-proj/build"))
        val gradleJavaMain = Files.createDirectories(gradleBuild.resolve("classes/java/main"))
        val gradleKotlinTest = Files.createDirectories(gradleBuild.resolve("classes/kotlin/test"))
        val gradleResTest = Files.createDirectories(gradleBuild.resolve("resources/test"))
        compileJavaSources(
            gradleJavaMain,
            mapOf("gr.demo.GrContract" to "package gr.demo; public interface GrContract { String ok(); }"),
        )
        Files.writeString(gradleKotlinTest.resolve("gr-kotlin-test.txt"), "kt-test")
        Files.writeString(gradleResTest.resolve("gr-res-test.properties"), "k=v")
        URLClassLoader(arrayOf(gradleJavaMain.toUri().toURL()), PortalV41HardeningAndDiagnosticsTest::class.java.classLoader).use { loader ->
            val resolved =
                PortalClasspath.resolve(
                    contract = loader.loadClass("gr.demo.GrContract"),
                    configured = runtimeModules,
                    cacheDirectory = tempDir.resolve("cache-gradle"),
                )
            val entries = collectJarEntries(resolved.guestClasspath)
            assertTrue("gr-kotlin-test.txt" in entries, "missing Gradle kotlin/test sibling: $entries")
            assertTrue("gr-res-test.properties" in entries, "missing Gradle resources/test sibling: $entries")
        }
    }

    @Test
    fun `CrossPlatformDevOnly canonicalizes symlinks and tolerates 0775 ancestors while strict fails closed with actionable hint`(
        @TempDir tempDir: Path,
    ) {
        val groupWritableRoot = Files.createDirectories(tempDir.resolve("gw-0775"))
        Files.setPosixFilePermissions(groupWritableRoot, PosixFilePermissions.fromString("rwxrwxr-x"))
        val realCache = Files.createDirectories(groupWritableRoot.resolve("real-cache"))
        Files.setPosixFilePermissions(realCache, PosixFilePermissions.fromString("rwxrwxr-x"))
        val symlinkCache = Files.createSymbolicLink(tempDir.resolve("link-cache"), realCache)

        val realExploded = Files.createDirectories(groupWritableRoot.resolve("real-exploded"))
        Files.writeString(realExploded.resolve("Marker.txt"), "dev-ok")
        val symlinkExploded = Files.createSymbolicLink(tempDir.resolve("link-exploded"), realExploded)

        val realGuestJar = writePlainJar(groupWritableRoot.resolve("guest-1.0.jar"), "g/A.txt", "a")
        val symlinkGuestJar = Files.createSymbolicLink(tempDir.resolve("link-guest-1.0.jar"), realGuestJar)

        // CrossPlatformDevOnly succeeds with symlinks and 0775 ancestors/cache.
        val devCache = VerifiedWorkerCache.directory(symlinkCache, strictMode = false)
        assertEquals(realCache.toRealPath(), devCache)
        val devSnapshot =
            PortalClasspath.snapshotDirectory(
                directory = symlinkExploded,
                cacheDirectory = symlinkCache,
                containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
            )
        assertTrue(Files.isRegularFile(devSnapshot, NOFOLLOW_LINKS))

        val runtimeModules =
            discoverOrSynthesizeRuntimeModules(
                dir = tempDir.resolve("synthetic-modules"),
                containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                cacheDirectory = symlinkCache,
            )
        val devResolved =
            PortalClasspath.resolve(
                contract = SamplePortalContract::class.java,
                configured = runtimeModules + listOf(symlinkGuestJar, symlinkExploded),
                containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                cacheDirectory = symlinkCache,
            )
        assertTrue(realGuestJar.toRealPath() in devResolved.guestClasspath)

        // LinuxKernelStrict stays fail-closed and provides actionable chmod 0700 + XDG_RUNTIME_DIR /tmp hint.
        val strictErr =
            assertThrows(IllegalArgumentException::class.java) {
                VerifiedWorkerCache.directory(groupWritableRoot.resolve("strict-cache"), strictMode = true)
            }
        val strictMsg = strictErr.message.orEmpty()
        assertTrue(strictMsg.contains("chmod 0700"), strictMsg)
        assertTrue(strictMsg.contains("\$XDG_RUNTIME_DIR") || strictMsg.contains("/tmp"), strictMsg)
    }

    @Test
    fun `validation ordering reports CrossPlatformDevOnly cgroup rejection before missing cgroupRoot and strict throws PortalCgroupUnavailableException`(
        @TempDir tempDir: Path,
    ) {
        val runtimeModules = discoverOrSynthesizeRuntimeModules(tempDir.resolve("synthetic-modules"))
        val handlerJar = writePlainJar(tempDir.resolve("raw-handler.jar"), "x/Y.txt", "ok")
        val cgroupProfile =
            PortalWorkerProfile(
                maxHeapBytes = 32L * 1024L * 1024L,
                memoryMaxBytes = 128L * 1024L * 1024L,
            )

        val devIsolateErr =
            assertThrows(IllegalArgumentException::class.java) {
                Portals.isolate(
                    contract = SamplePortalContract::class.java,
                    implementationClassName = "dev.mazewall.portal.UnusedImpl",
                    config =
                        PortalIsolateConfig(
                            workerClasspath = runtimeModules,
                            workerProfile = cgroupProfile,
                            cgroupRoot = null,
                            containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                        ),
                )
            }
        assertTrue(devIsolateErr.message.orEmpty().contains("CrossPlatformDevOnly"), devIsolateErr.message)
        assertTrue(devIsolateErr.message.orEmpty().contains("cgroup", ignoreCase = true), devIsolateErr.message)

        val devRawErr =
            assertThrows(IllegalArgumentException::class.java) {
                RawPortal
                    .builder("test.UnusedRawHandler", runtimeModules, listOf(handlerJar))
                    .workerProfile(cgroupProfile)
                    .containmentPolicy(PortalContainmentPolicy.CrossPlatformDevOnly)
                    .open()
            }
        assertTrue(devRawErr.message.orEmpty().contains("CrossPlatformDevOnly"), devRawErr.message)
        assertTrue(devRawErr.message.orEmpty().contains("cgroup", ignoreCase = true), devRawErr.message)

        // LinuxKernelStrict with requiresCgroup && cgroupRoot == null throws PortalCgroupUnavailableException consistently.
        assertThrows(PortalCgroupUnavailableException::class.java) {
            Portals.isolate(
                contract = SamplePortalContract::class.java,
                implementationClassName = "dev.mazewall.portal.UnusedImpl",
                config =
                    PortalIsolateConfig(
                        workerClasspath = runtimeModules,
                        workerProfile = cgroupProfile,
                        cgroupRoot = null,
                        containmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
                    ),
            )
        }
        assertThrows(PortalCgroupUnavailableException::class.java) {
            RawPortal
                .builder("test.UnusedRawHandler", runtimeModules, listOf(handlerJar))
                .workerProfile(cgroupProfile)
                .containmentPolicy(PortalContainmentPolicy.LinuxKernelStrict)
                .open()
        }
    }

    @Test
    fun `dev blob transfer rejects mode 2 outside dev scope and adopts only verified files inside active dev endpoint`(
        @TempDir tempDir: Path,
    ) {
        // Large host PortalBlob.fromBytes stays lazy/inline without calling memfd_create.
        val nineMiB = ByteArray(9 * 1024 * 1024) { (it and 0x7F).toByte() }
        PortalBlob.fromBytes(nineMiB).use { blob ->
            assertTrue(blob.isInline)
            assertEquals(nineMiB.size.toLong(), blob.sizeBytes)
        }

        // BLOB_MODE_DEV_FILE rejected outside CrossPlatformDevOnly worker scope.
        val devFileWire =
            PortalRequestWriter()
                .apply {
                    byte(PortalRequestWriter.BLOB_MODE_DEV_FILE)
                    string(tempDir.resolve("mzw-dev-in-fake.blob").toString())
                    long(4L)
                }.toByteArray()
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(devFileWire).portalBlob()
        }

        // Outbound dev file adoption: rejects inactive dir, accepts active dir, moves atomically, deletes on close.
        val outsideFile = Files.write(tempDir.resolve("dev-out-outside.blob"), byteArrayOf(1, 2, 3))
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalBlobSupport.adoptOutboundDevBlobFile(
                rawPath = outsideFile.toString(),
                expectedSizeBytes = 3L,
                maxBulkOutputBytes = 1024L,
                isActiveDevDir = CrossPlatformDevEndpoint::isActiveDirectory,
            )
        }

        val endpoint = CrossPlatformDevEndpoint.create()
        try {
            val payload = byteArrayOf(10, 20, 30, 40)
            val staged = PortalBlobSupport.createPrivateTempFile(endpoint.dir, PortalBlobSupport.DEV_OUTBOUND_PREFIX)
            Files.write(staged, payload)
            val adopted =
                PortalBlobSupport.adoptOutboundDevBlobFile(
                    rawPath = staged.toString(),
                    expectedSizeBytes = payload.size.toLong(),
                    maxBulkOutputBytes = 1024L,
                    isActiveDevDir = CrossPlatformDevEndpoint::isActiveDirectory,
                )
            assertFalse(Files.exists(staged, NOFOLLOW_LINKS), "staged file should have been moved")
            PortalBlob.fromDevTransferFile(adopted, payload.size.toLong(), deleteOnClose = true).use { adoptedBlob ->
                assertArrayEquals(payload, adoptedBlob.asInputStream().use { it.readBytes() })
            }
            assertFalse(Files.exists(adopted, NOFOLLOW_LINKS), "adopted dev blob must be deleted on close")
        } finally {
            endpoint.retire()
        }

        // Custom host tmpdir != worker java.io.tmpdir: validateInboundDevBlobFile checks expectedParentDir (devBlobDir.parent).
        val customHostTmp = Files.createDirectory(tempDir.resolve("custom-host-tmp")).toRealPath()
        val inboundFile = PortalBlobSupport.createPrivateTempFile(customHostTmp, PortalBlobSupport.DEV_INBOUND_PREFIX)
        Files.write(inboundFile, byteArrayOf(5, 6, 7))
        assertEquals(inboundFile, PortalBlobSupport.validateInboundDevBlobFile(inboundFile.toString(), 3L, customHostTmp))
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalBlobSupport.validateInboundDevBlobFile(inboundFile.toString(), 3L, tempDir.toRealPath())
        }

        // Auxiliary FD budget exhaustion rejects the 2nd large blob BEFORE calling materializeForMemfdTransfer (stays inline).
        val large = ByteArray(PortalBlob.INLINE_THRESHOLD_BYTES + 16) { (it and 0x7F).toByte() }
        PortalBlob.fromBytes(large).use { first ->
            PortalBlob.fromBytes(large).use { second ->
                val writer = PortalRequestWriter().withAuxiliaryFdBudget(1)
                writer.blob(first)
                assertFalse(first.isInline)
                val overBudget = assertThrows(PortalCallException::class.java) { writer.blob(second) }
                assertEquals(PortalInvocationEvidence.NOT_STARTED, overBudget.evidence)
                assertTrue(second.isInline, "budget-rejected blob must stay inline without memfd_create side effect")
            }
        }

        // OwnedTempFile -> materializeForMemfdTransfer(customEngine) keeps stream readable and closes via customEngine.
        val tempBacking = PortalBlobSupport.createPrivateTempFile(tempDir, PortalBlobSupport.DEV_HOST_SPILL_PREFIX)
        Files.write(tempBacking, large)
        val real = LinuxNative.snapshot()
        var customCloseCount = 0
        val trackingEngine =
            object : NativeEngine by real {
                override val fileSystem: NativeFileSystem =
                    object : NativeFileSystem by real.fileSystem {
                        override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            customCloseCount++
                            return real.fileSystem.close(fd)
                        }
                    }
            }
        PortalBlob.fromDevTransferFile(tempBacking, large.size.toLong(), deleteOnClose = true).use { blob ->
            blob.asInputStream().use { stream ->
                val head = ByteArray(1024)
                assertEquals(head.size, stream.read(head))
                blob.materializeForMemfdTransfer(trackingEngine)
                assertFalse(Files.exists(tempBacking, NOFOLLOW_LINKS))
                val tail = stream.readAllBytes()
                assertArrayEquals(large, head + tail)
            }
        }
        assertEquals(1, customCloseCount, "close() must use the engine passed to materializeForMemfdTransfer")
    }

    @Test
    fun `BoundaryTypes, PortalCodec, PortalRequestWriter, PortalFrame, and missing-worker diagnostics give actionable hints`(
        @TempDir tempDir: Path,
    ) {
        val ctx = BoundaryTypes.PathContext.parameter("DemoService", "process", "arg")
        val streamErr =
            assertThrows(IllegalArgumentException::class.java) {
                BoundaryTypes.kindOfParameter(InputStream::class.java, ctx)
            }
        assertTrue(streamErr.message.orEmpty().contains("@PortalInputSnapshotAdapter"), streamErr.message)
        assertTrue(streamErr.message.orEmpty().contains("PortalBlob"), streamErr.message)

        val pathErr =
            assertThrows(IllegalArgumentException::class.java) {
                BoundaryTypes.kindOfParameter(Path::class.java, ctx)
            }
        assertTrue(pathErr.message.orEmpty().contains("Capability.ReadFd"), pathErr.message)
        assertTrue(pathErr.message.orEmpty().contains("PortalGrantRoots"), pathErr.message)

        val fileErr =
            assertThrows(IllegalArgumentException::class.java) {
                BoundaryTypes.kindOfParameter(File::class.java, ctx)
            }
        assertTrue(fileErr.message.orEmpty().contains("Capability.ReadFd"), fileErr.message)

        val javaTimeErr =
            assertThrows(IllegalArgumentException::class.java) {
                BoundaryTypes.kindOfParameter(YearMonth::class.java, ctx)
            }
        assertTrue(javaTimeErr.message.orEmpty().contains("PortalTypeAdapter"), javaTimeErr.message)

        val writerBytesErr =
            assertThrows(PortalCallException::class.java) {
                PortalRequestWriter().bytes(ByteArray(PortalCodec.MAX_PAYLOAD_BYTES + 1))
            }
        assertTrue(writerBytesErr.message.orEmpty().contains("consider using PortalBlob for payloads > 8 MiB"), writerBytesErr.message)

        val codecReaderErr =
            assertThrows(PortalMalformedPayloadException::class.java) {
                PortalCodec.Reader(PortalCodec.encodeInt(PortalCodec.MAX_PAYLOAD_BYTES + 1)).bytes()
            }
        assertTrue(codecReaderErr.message.orEmpty().contains("consider using PortalBlob for payloads > 8 MiB"), codecReaderErr.message)

        val frameErr =
            assertThrows(IllegalArgumentException::class.java) {
                PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, ByteArray(PortalCodec.MAX_PAYLOAD_BYTES + 1), 0)
            }
        assertTrue(frameErr.message.orEmpty().contains("consider using PortalBlob for payloads > 8 MiB"), frameErr.message)

        // Missing dev.mazewall.portal.worker reports exact Gradle/Maven dependency hint.
        val previousTestFlag = System.getProperty("dev.mazewall.test")
        try {
            System.clearProperty("dev.mazewall.test")
            val missingWorkerErr =
                assertThrows(IllegalArgumentException::class.java) {
                    PortalClasspath.resolve(
                        contract = SamplePortalContract::class.java,
                        configured = emptyList(),
                        cacheDirectory = tempDir.resolve("missing-worker-cache"),
                    )
                }
            val msg = missingWorkerErr.message.orEmpty()
            assertTrue(msg.contains("dev.mazewall.portal.worker"), msg)
            assertTrue(msg.contains("runtimeOnly(\"dev.mazewall:portals-worker:<version>\")"), msg)
            assertTrue(msg.contains(":portals:worker"), msg)
        } finally {
            if (previousTestFlag != null) {
                System.setProperty("dev.mazewall.test", previousTestFlag)
            }
        }
    }

    private fun buildPartialShadeJar(
        target: Path,
        moduleName: String,
        declaredPackages: List<String>,
        extraClassEntries: List<String>,
    ): Path {
        val moduleInfoBytes =
            ClassFile.of().build(ClassDesc.ofInternalName("module-info")) { cb ->
                cb.withFlags(ClassFile.ACC_MODULE)
                cb.with(
                    ModuleAttribute.of(ModuleDesc.of(moduleName)) { mb ->
                        mb.requires(ModuleDesc.of("java.base"), ClassFile.ACC_MANDATED, null)
                    },
                )
                if (declaredPackages.isNotEmpty()) {
                    cb.with(ModulePackagesAttribute.ofNames(declaredPackages.map(PackageDesc::of)))
                }
            }
        JarOutputStream(Files.newOutputStream(target)).use { jar ->
            val manifest = Manifest().apply { mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0" }
            jar.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            manifest.write(jar)
            jar.closeEntry()
            jar.putNextEntry(JarEntry("module-info.class"))
            jar.write(moduleInfoBytes)
            jar.closeEntry()
            for (entry in extraClassEntries) {
                jar.putNextEntry(JarEntry(entry))
                jar.write(byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte()))
                jar.closeEntry()
            }
        }
        return target
    }

    private fun writePlainJar(
        path: Path,
        entryName: String,
        content: String,
    ): Path {
        val out = ByteArrayOutputStream()
        JarOutputStream(out).use { jar ->
            val manifest = Manifest().apply { mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0" }
            jar.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            manifest.write(jar)
            jar.closeEntry()
            jar.putNextEntry(JarEntry(entryName))
            jar.write(content.toByteArray(Charsets.UTF_8))
            jar.closeEntry()
        }
        Files.write(path, out.toByteArray())
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r--r--"))
        return path
    }

    private fun zipDirectoryToJar(
        dir: Path,
        target: Path,
    ): Path {
        JarOutputStream(Files.newOutputStream(target)).use { jar ->
            Files.walk(dir).use { stream ->
                stream.filter { Files.isRegularFile(it) }.sorted().forEach { file ->
                    val rel = dir.relativize(file).toString().replace(File.separatorChar, '/')
                    jar.putNextEntry(JarEntry(rel))
                    jar.write(Files.readAllBytes(file))
                    jar.closeEntry()
                }
            }
        }
        Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rw-r--r--"))
        return target
    }

    private fun compileJavaSources(
        outputDir: Path,
        sources: Map<String, String>,
        extraClasspath: List<Path> = emptyList(),
    ) {
        val srcRoot = Files.createTempDirectory("v41-src-")
        try {
            val files =
                sources.map { (fqcn, code) ->
                    val file = srcRoot.resolve(fqcn.replace('.', File.separatorChar) + ".java")
                    Files.createDirectories(file.parent)
                    Files.writeString(file, code)
                }
            val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler())
            compiler.getStandardFileManager(null, null, null).use { fm ->
                val options =
                    buildList {
                        add("-d")
                        add(outputDir.toString())
                        if (extraClasspath.isNotEmpty()) {
                            add("-classpath")
                            add(extraClasspath.joinToString(File.pathSeparator))
                        }
                    }
                val errors = java.io.StringWriter()
                val ok = compiler.getTask(errors, fm, null, options, null, fm.getJavaFileObjectsFromPaths(files)).call()
                assertTrue(ok, "javac failed:\n$errors")
            }
        } finally {
            Files.walk(srcRoot).use { stream ->
                stream.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) }
            }
        }
    }

    private fun collectJarEntries(jars: List<Path>): Set<String> =
        jars
            .flatMap { jar ->
                ZipFile(jar.toFile()).use { zf ->
                    zf
                        .entries()
                        .asSequence()
                        .map(ZipEntry::getName)
                        .toList()
                }
            }.toSet()
}
