package dev.mazewall.portal

import dev.mazewall.portal.spi.PortalGrantIssuer
import dev.mazewall.portal.spi.PortalGrantProvenance
import dev.mazewall.portal.spi.PortalGrantTransfer
import dev.mazewall.portal.spi.PortalInternalMethods
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.RawPortalProtocol
import dev.mazewall.portal.spi.openGrantedRead
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

internal class RawPortalTest {
    @Test
    fun `RawPortalProtocol validates toolId and encodes or decodes requests`() {
        val validIds = listOf("a", "tool.v1", "ns/op:2", "A_B-C.1:2/3", "x".repeat(RawPortalProtocol.MAX_TOOL_ID_LENGTH))
        for (id in validIds) {
            RawPortalProtocol.validateToolId(id)
            val payload = byteArrayOf(1, 2, 3)
            val encoded = RawPortalProtocol.encodeRequest(id, payload, 1024)
            val decoded = RawPortalProtocol.decodeRequest(encoded)
            assertEquals(id, decoded.toolId)
            assertArrayEquals(payload, decoded.payload)
        }

        val invalidIds =
            listOf(
                "",
                ".leading-dot",
                "-leading-dash",
                "_leading-underscore",
                "has space",
                "line\nbreak",
                "nul\u0000byte",
                "bad\uD800surrogate",
                "non-ascii-\u00E9",
                "a".repeat(RawPortalProtocol.MAX_TOOL_ID_LENGTH + 1),
            )
        for (bad in invalidIds) {
            assertThrows(IllegalArgumentException::class.java, { RawPortalProtocol.validateToolId(bad) }, bad)
            val forged = PortalRequestWriter(1024)
                .apply {
                    if (bad == "bad\uD800surrogate") {
                        bytes(
                            "bad".encodeToByteArray() +
                                byteArrayOf(0xED.toByte(), 0xA0.toByte(), 0x80.toByte()) +
                                "surrogate".encodeToByteArray(),
                        )
                    } else {
                        string(bad)
                    }
                    bytes(ByteArray(0))
                }.toByteArray()
            assertThrows(PortalMalformedPayloadException::class.java, { RawPortalProtocol.decodeRequest(forged) }, bad)
        }
    }

    @Test
    fun `RawPortalProtocol rejects oversized payloads and malformed wire frames`() {
        val overflow =
            assertThrows(PortalCallException::class.java) {
                RawPortalProtocol.encodeRequest("op", ByteArray(64), maxBytes = 32)
            }
        assertEquals(PortalInvocationEvidence.NOT_STARTED, overflow.evidence)

        val valid = RawPortalProtocol.encodeRequest("op", byteArrayOf(9, 8), 1024)
        assertThrows(PortalMalformedPayloadException::class.java) {
            RawPortalProtocol.decodeRequest(valid + byteArrayOf(1))
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            RawPortalProtocol.decodeRequest(valid.copyOf(valid.size - 1))
        }
    }

    @Test
    fun `RawPortalProtocol validates handler class names and blocks reserved packages`() {
        RawPortalProtocol.validateHandlerClassName("com.example.MyHandler")
        RawPortalProtocol.validateHandlerClassName("com.example.Outer\$Nested1")

        val badNames =
            listOf(
                "",
                "   ",
                "123Invalid",
                "com.example..DoubleDot",
                "java.lang.String",
                "javax.script.ScriptEngine",
                "jdk.internal.misc.Holder",
                "sun.security.Evil",
                "kotlin.Unit",
                "dev.mazewall.enforcer.Evil",
                "dev.mazewall.platform.Evil",
                "dev.mazewall.ffi.Evil",
                "dev.mazewall.portal.worker.PortalWorkerMain",
                "com." + "a".repeat(RawPortalProtocol.MAX_HANDLER_CLASS_NAME_LENGTH),
            )
        for (bad in badNames) {
            assertThrows(IllegalArgumentException::class.java, {
                RawPortalProtocol.validateHandlerClassName(bad)
            }, bad)
        }
    }

    @Test
    fun `builder rejects invalid classpaths launch profiles and scoped grant roots`(
        @TempDir tempDir: Path,
    ) {
        val runtimeJar = writeEmptyJar(tempDir.resolve("runtime.jar"))
        val handlerJar = writeEmptyJar(tempDir.resolve("handler.jar"))

        assertThrows(IllegalArgumentException::class.java) {
            RawPortal.builder("com.example.Handler", emptyList(), listOf(handlerJar)).open()
        }
        assertThrows(IllegalArgumentException::class.java) {
            RawPortal.builder("com.example.Handler", listOf(runtimeJar), emptyList()).open()
        }
        assertThrows(IllegalArgumentException::class.java) {
            RawPortal.builder("com.example.Handler", listOf(runtimeJar), listOf(tempDir)).open()
        }
        val nonJar = Files.writeString(tempDir.resolve("handler.zip"), "not-jar")
        assertThrows(IllegalArgumentException::class.java) {
            RawPortal.builder("com.example.Handler", listOf(runtimeJar), listOf(nonJar)).open()
        }
        assertThrows(IllegalArgumentException::class.java) {
            RawPortal.builder("com.example.Handler", listOf(runtimeJar), listOf(tempDir.resolve("missing.jar"))).open()
        }
        assertThrows(IllegalArgumentException::class.java) {
            RawPortal.builder("com.example.Handler", listOf(runtimeJar), listOf(handlerJar, handlerJar)).open()
        }
        assertThrows(IllegalArgumentException::class.java) {
            RawPortal.builder("com.example.Handler", listOf(runtimeJar), listOf(Path.of("$tempDir/*"))).open()
        }
        assertThrows(IllegalArgumentException::class.java) {
            RawPortal.builder("com.example.Handler", listOf(runtimeJar), listOf(Path.of("${handlerJar}${File.pathSeparator}extra.jar"))).open()
        }

        val symlinkJar = Files.createSymbolicLink(tempDir.resolve("link.jar"), handlerJar)
        assertThrows(IllegalArgumentException::class.java) {
            RawPortal.builder("com.example.Handler", listOf(runtimeJar), listOf(symlinkJar)).open()
        }
        val symlinkDir = Files.createSymbolicLink(tempDir.resolve("linkdir"), Files.createDirectory(tempDir.resolve("realdir")))
        val nestedJar = writeEmptyJar(tempDir.resolve("realdir").resolve("nested.jar"))
        assertThrows(IllegalArgumentException::class.java) {
            RawPortal.builder("com.example.Handler", listOf(runtimeJar), listOf(symlinkDir.resolve(nestedJar.fileName))).open()
        }

        val groupWritableJar = writeEmptyJar(tempDir.resolve("group-writable.jar"))
        Files.setPosixFilePermissions(groupWritableJar, PosixFilePermissions.fromString("rw-rw-r--"))
        if (dev.mazewall.portal.spi.ClasspathTrustContext
            .currentProcess()
            .isSingleMemberUpg
        ) {
            dev.mazewall.portal.spi.RawPortalClasspathValidation
                .validateHandlerClasspath(listOf(groupWritableJar))
        } else {
            assertThrows(IllegalArgumentException::class.java) {
                RawPortal.builder("com.example.Handler", listOf(runtimeJar), listOf(groupWritableJar)).open()
            }
        }
        val setgidGroupWritableJar = writeEmptyJar(tempDir.resolve("setgid-group-writable.jar"))
        Files.setAttribute(setgidGroupWritableJar, "unix:mode", 0b010_110_110_100)
        assertThrows(IllegalArgumentException::class.java) {
            RawPortal.builder("com.example.Handler", listOf(runtimeJar), listOf(setgidGroupWritableJar)).open()
        }
        val worldWritableJar = writeEmptyJar(tempDir.resolve("world-writable.jar"))
        Files.setPosixFilePermissions(worldWritableJar, PosixFilePermissions.fromString("rw-r--rw-"))
        assertThrows(IllegalArgumentException::class.java) {
            RawPortal.builder("com.example.Handler", listOf(runtimeJar), listOf(worldWritableJar)).open()
        }

        // Deferred classpath validation lets callers configure CrossPlatformDevOnly after builder(...) with exploded runtime dirs.
        val explodedRuntimeDir = Files.createDirectory(tempDir.resolve("exploded-runtime"))
        assertThrows(IllegalArgumentException::class.java) {
            RawPortal.builder("com.example.Handler", listOf(explodedRuntimeDir), listOf(handlerJar)).open()
        }
        RawPortal
            .builder("com.example.Handler", listOf(explodedRuntimeDir), listOf(handlerJar))
            .containmentPolicy(PortalContainmentPolicy.CrossPlatformDevOnly)
        assertEquals(
            listOf(explodedRuntimeDir.toRealPath()),
            dev.mazewall.portal.spi.RawPortalClasspathValidation
                .validateWorkerRuntimeClasspath(listOf(explodedRuntimeDir), PortalContainmentPolicy.CrossPlatformDevOnly),
        )

        val builder = RawPortal.builder("com.example.Handler", listOf(runtimeJar), listOf(handlerJar))
        assertThrows(IllegalArgumentException::class.java) {
            builder.launchProfile(PortalLaunchProfile.inheritedEnvironment())
        }
        assertThrows(IllegalArgumentException::class.java) {
            builder.launchProfile(PortalLaunchProfile(preparation = { }))
        }
        assertThrows(IllegalArgumentException::class.java) {
            builder.launchProfile(PortalLaunchProfile.isolated(tempDir.resolve("isolated.sock")))
        }

        val grantDir = Files.createDirectory(tempDir.resolve("grants"))
        val scoped =
            PortalGrantRoots.scoped(
                listOf(PortalGrantRoot(PortalGrantRootId("data"), grantDir)),
                listOf(PortalGrantRecipient(PortalGrantRootId("data"), PortalServiceId("svc"))),
            )
        assertThrows(IllegalArgumentException::class.java) {
            builder.grantRoots(scoped)
        }
    }

    @Test
    fun `PortalWorkerGeneration captureRaw provides domain separation and content hashing`(
        @TempDir tempDir: Path,
    ) {
        val runtimeJar = writeEmptyJar(tempDir.resolve("runtime.jar"))
        val handlerJarA = writeEmptyJar(tempDir.resolve("handlerA.jar"), entryText = "v1")
        val handlerJarB = writeEmptyJar(tempDir.resolve("handlerB.jar"), entryText = "v2")

        val genA1 = PortalWorkerGeneration.captureRaw(runtimeJar.toString(), "com.example.HandlerA", listOf(handlerJarA))
        val genA2 = PortalWorkerGeneration.captureRaw(runtimeJar.toString(), "com.example.HandlerA", listOf(handlerJarA))
        val genDiffJar = PortalWorkerGeneration.captureRaw(runtimeJar.toString(), "com.example.HandlerA", listOf(handlerJarB))
        val genDiffClass = PortalWorkerGeneration.captureRaw(runtimeJar.toString(), "com.example.HandlerB", listOf(handlerJarA))
        val genGenerated = PortalWorkerGeneration.capture(runtimeJar.toString(), null, emptyList())

        assertEquals(genA1, genA2)
        assertNotEquals(genA1.inputs, genDiffJar.inputs)
        assertEquals(genA1.manifests, genDiffJar.manifests)
        assertEquals(genA1.inputs, genDiffClass.inputs)
        assertNotEquals(genA1.manifests, genDiffClass.manifests)
        assertNotEquals(genA1.inputs, genGenerated.inputs)
        assertNotEquals(genA1.manifests, genGenerated.manifests)
    }

    @Test
    fun `PortalWorkerGeneration captureRaw rejects worker classpath containing generated manifests`(
        @TempDir tempDir: Path,
    ) {
        val runtimeJar = tempDir.resolve("runtime-with-manifest.jar")
        JarOutputStream(Files.newOutputStream(runtimeJar)).use { jar ->
            jar.putNextEntry(JarEntry("META-INF/mazewall/portal/services.index"))
            jar.write("echo\n".toByteArray(Charsets.UTF_8))
            jar.closeEntry()
        }
        val handlerJar = writeEmptyJar(tempDir.resolve("handler.jar"))
        val failure =
            assertThrows(IllegalArgumentException::class.java) {
                PortalWorkerGeneration.captureRaw(runtimeJar.toString(), "com.example.HandlerA", listOf(handlerJar))
            }
        assertTrue(failure.message.orEmpty().contains("generated service manifests"), failure.message)
    }

    @Test
    fun `PortalGrantTransfer forRawPortal enforces issuer recipient and non-null provenance`(
        @TempDir tempDir: Path,
    ) {
        Files.writeString(tempDir.resolve("doc.txt"), "hello")
        val issuerA = PortalGrantIssuer()
        val issuerB = PortalGrantIssuer()
        val rootId = PortalGrantRootId("data")
        val grantA = openGrantedRead(tempDir, "doc.txt", PortalGrantProvenance(issuerA, rootId, RawPortalProtocol.RAW_SERVICE_ID))
        val grantForeign = openGrantedRead(tempDir, "doc.txt", PortalGrantProvenance(issuerB, rootId, RawPortalProtocol.RAW_SERVICE_ID))
        val grantNull = openGrantedRead(tempDir, "doc.txt", provenance = null)

        val transferA = PortalGrantTransfer.forRawPortal(issuerA, RawPortalProtocol.RAW_SERVICE_ID, PortalInternalMethods.RAW_INVOKE)
        try {
            transferA.run {
                PortalGrantTransfer.verify(issuerA, PortalInternalMethods.RAW_INVOKE, listOf(grantA))
            }
            val mismatchedMethod =
                assertThrows(PortalCallException::class.java) {
                    transferA.run {
                        PortalGrantTransfer.verify(issuerA, PortalMethod.Echo, listOf(grantA))
                    }
                }
            assertEquals(PortalInvocationEvidence.NOT_STARTED, mismatchedMethod.evidence)

            val foreignDenied =
                assertThrows(PortalCallException::class.java) {
                    transferA.run {
                        PortalGrantTransfer.verify(issuerA, PortalInternalMethods.RAW_INVOKE, listOf(grantForeign))
                    }
                }
            assertEquals(PortalInvocationEvidence.NOT_STARTED, foreignDenied.evidence)

            val nullDenied =
                assertThrows(PortalCallException::class.java) {
                    transferA.run {
                        PortalGrantTransfer.verify(issuerA, PortalInternalMethods.RAW_INVOKE, listOf(grantNull))
                    }
                }
            assertEquals(PortalInvocationEvidence.NOT_STARTED, nullDenied.evidence)
        } finally {
            Capability.closeAll(listOf(grantA, grantForeign, grantNull))
        }
    }

    @Test
    fun `PortalGrantTransfer forMethod rejects unprovenanced and cross-runtime grants on unannotated slots`(
        @TempDir tempDir: Path,
    ) {
        Files.writeString(tempDir.resolve("doc.txt"), "hello")
        val issuerA = PortalGrantIssuer()
        val issuerB = PortalGrantIssuer()
        val rootId = PortalGrantRootId("data")
        val serviceId = PortalServiceId("svc")
        val method = UnannotatedReadContract::class.java.getMethod("read", Capability.ReadFd::class.java)
        val grantUnprovenanced = openGrantedRead(tempDir, "doc.txt", provenance = null)
        val grantFromOtherRuntime = openGrantedRead(tempDir, "doc.txt", PortalGrantProvenance(issuerB, rootId, recipient = null))
        val grantValidUnscoped = openGrantedRead(tempDir, "doc.txt", PortalGrantProvenance(issuerA, rootId, recipient = null))
        val grantValidScoped = openGrantedRead(tempDir, "doc.txt", PortalGrantProvenance(issuerA, rootId, recipient = serviceId))

        val scopedTransfer =
            PortalGrantTransfer.forMethod(
                issuer = issuerA,
                recipient = serviceId,
                contract = UnannotatedReadContract::class.java,
                method = method,
                requireProvenance = true,
                requireScopedRecipient = true,
            )
        val unscopedTransfer =
            PortalGrantTransfer.forMethod(
                issuer = issuerA,
                recipient = serviceId,
                contract = UnannotatedReadContract::class.java,
                method = method,
                requireProvenance = true,
                requireScopedRecipient = false,
            )
        try {
            val generated = generatedPortalMethod(UnannotatedReadContract::class.java, method)
            assertThrows(PortalCallException::class.java) {
                scopedTransfer.run { PortalGrantTransfer.verify(issuerA, generated, listOf(grantUnprovenanced)) }
            }
            assertThrows(PortalCallException::class.java) {
                scopedTransfer.run { PortalGrantTransfer.verify(issuerA, generated, listOf(grantValidUnscoped)) }
            }
            assertThrows(PortalCallException::class.java) {
                unscopedTransfer.run { PortalGrantTransfer.verify(issuerA, generated, listOf(grantFromOtherRuntime)) }
            }
            scopedTransfer.run { PortalGrantTransfer.verify(issuerA, generated, listOf(grantValidScoped)) }
            unscopedTransfer.run { PortalGrantTransfer.verify(issuerA, generated, listOf(grantValidUnscoped)) }
        } finally {
            Capability.closeAll(listOf(grantUnprovenanced, grantFromOtherRuntime, grantValidUnscoped, grantValidScoped))
        }
    }

    private interface UnannotatedReadContract {
        fun read(fd: Capability.ReadFd): String
    }

    private fun writeEmptyJar(
        path: Path,
        entryText: String = "content",
    ): Path {
        JarOutputStream(Files.newOutputStream(path)).use { out ->
            out.putNextEntry(JarEntry("marker.txt"))
            out.write(entryText.toByteArray())
            out.closeEntry()
        }
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r--r--"))
        return path
    }
}
