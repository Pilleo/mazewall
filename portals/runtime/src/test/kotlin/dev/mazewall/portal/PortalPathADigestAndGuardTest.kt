@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal

import dev.mazewall.platform.subprocess.ElfDynamicDependencyParser
import dev.mazewall.portal.internal.PortalBrokerPolicy
import dev.mazewall.portal.internal.PortalNativeImageAttestation
import dev.mazewall.portal.spi.ClasspathTrustContext
import dev.mazewall.portal.spi.PortalNativeImageElfCheck
import dev.mazewall.portal.spi.PosixPathTrust
import dev.mazewall.portal.spi.schema.BoundaryTypes
import dev.mazewall.portal.spi.schema.PortalWireMethodDescriptor
import dev.mazewall.portal.spi.schema.PortalWireParameterDescriptor
import dev.mazewall.portal.spi.schema.PortalWireReplyDescriptor
import dev.mazewall.portal.spi.schema.PortalWireSchema
import dev.mazewall.portal.spi.schema.RuntimeSchemaCompiler
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import test.patha.SamplePathAWireContract
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.time.Duration
import java.util.EnumSet
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

internal class PortalPathADigestAndGuardTest {
    private val validSha = "0123456789abcdef".repeat(4)
    private val validFp = "sha256:${"a".repeat(64)}"

    @PortalHandle
    interface SampleHandle : AutoCloseable {
        fun ping(): String
    }

    interface HandleReturningContract {
        fun open(): SampleHandle
    }

    interface HandleParamContract {
        fun accept(handle: SampleHandle): String
    }

    interface GenericHandleBase<T> {
        fun openGeneric(): T

        fun acceptGeneric(value: T): String
    }

    interface InheritedGenericHandleContract : GenericHandleBase<SampleHandle>

    interface SuspendHandleContract {
        suspend fun openAsync(): SampleHandle
    }

    interface SuspendHandleParamContract {
        suspend fun acceptAsync(handle: SampleHandle): String
    }

    interface SuspendGenericHandleBase<T> {
        suspend fun openGenericAsync(): T
    }

    interface InheritedSuspendGenericHandleContract : SuspendGenericHandleBase<SampleHandle>

    class DummyAdapter : PortalTypeAdapter<java.lang.StringBuilder, String> {
        override val id: String = "sb-v1"
        override val externalType: Class<java.lang.StringBuilder> = java.lang.StringBuilder::class.java
        override val wireType: Class<String> = String::class.java

        override fun toWire(value: java.lang.StringBuilder): String = value.toString()

        override fun fromWire(wire: String): java.lang.StringBuilder = java.lang.StringBuilder(wire)
    }

    @Test
    fun `fromDigestFile loads plain hex and sha256sum sidecars and toBuilder preserves fields`(
        @TempDir tempDir: Path,
    ) {
        Files.setPosixFilePermissions(tempDir, PosixPathTrust.PRIVATE_DIR_PERMISSIONS)
        val binary = tempDir.resolve("my-native-worker")
        Files.write(binary, byteArrayOf(1, 2, 3))
        Files.setPosixFilePermissions(binary, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)

        // Default sibling <binary>.sha256 with uppercase hex + trailing LF.
        val defaultSidecar = tempDir.resolve("my-native-worker.sha256")
        Files.writeString(defaultSidecar, "${validSha.uppercase()}\n")
        Files.setPosixFilePermissions(defaultSidecar, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
        val fromDefault = PortalNativeImageSpec.fromDigestFile(binary)
        assertEquals(binary, fromDefault.binaryPath)
        assertEquals(validSha, fromDefault.normalizedSha256)

        // Plain hex without trailing newline.
        val noNewline = tempDir.resolve("plain.sha256")
        Files.writeString(noNewline, validSha)
        Files.setPosixFilePermissions(noNewline, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
        assertEquals(validSha, PortalNativeImageSpec.fromDigestFile(binary, noNewline).normalizedSha256)

        // GNU sha256sum text mode (two spaces + exact basename).
        val textMode = tempDir.resolve("text.sha256")
        Files.writeString(textMode, "$validSha  my-native-worker\n")
        Files.setPosixFilePermissions(textMode, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
        assertEquals(validSha, PortalNativeImageSpec.fromDigestFile(binary, textMode).normalizedSha256)

        // GNU sha256sum binary mode (space + asterisk + exact basename + CRLF).
        val binMode = tempDir.resolve("bin.sha256")
        Files.writeString(binMode, "$validSha *my-native-worker\r\n")
        Files.setPosixFilePermissions(binMode, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
        assertEquals(validSha, PortalNativeImageSpec.fromDigestFile(binary, binMode).normalizedSha256)

        // toBuilder preserves all fields and supports fluent overrides.
        val customized =
            fromDefault
                .toBuilder()
                .idleTimeout(Duration.ofSeconds(12))
                .addAllowedDependency("libssl.so.3")
                .isolatePerCall(true)
                .build()
        assertEquals(binary, customized.binaryPath)
        assertEquals(validSha, customized.normalizedSha256)
        assertEquals(Duration.ofSeconds(12), customized.idleTimeout)
        assertEquals(setOf("libssl.so.3"), customized.allowedDependencies)
        assertTrue(customized.isolatePerCall)
        val roundTripped = customized.toBuilder().build()
        assertEquals(customized, roundTripped)
    }

    @Test
    fun `fromDigestFile enforces P-1 symlink, permission, UPG, size, multiline, and traversal guards`(
        @TempDir tempDir: Path,
    ) {
        Files.setPosixFilePermissions(tempDir, PosixPathTrust.PRIVATE_DIR_PERMISSIONS)
        val binary = tempDir.resolve("worker-bin")
        Files.write(binary, byteArrayOf(0))

        // Relative paths and trailing '.' / '..' fail closed before sibling resolution.
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageSpec.fromDigestFile(Path.of("relative/worker-bin"))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageSpec.fromDigestFile(tempDir.resolve("."))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageSpec.fromDigestFile(tempDir.resolve(".."))
        }
        val goodSidecar = tempDir.resolve("good.sha256")
        Files.writeString(goodSidecar, "$validSha\n")
        Files.setPosixFilePermissions(goodSidecar, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageSpec.fromDigestFile(binary, Path.of("relative.sha256"))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageSpec.fromDigestFile(binary, tempDir.resolve("missing.sha256"))
        }

        // Leaf symlink digest file rejected.
        val leafSymlink = tempDir.resolve("symlink.sha256")
        Files.createSymbolicLink(leafSymlink, goodSidecar)
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageSpec.fromDigestFile(binary, leafSymlink)
        }

        // Ancestor symlink directory rejected (direct and via symlink/..).
        val realSub = Files.createDirectory(tempDir.resolve("real-sub"))
        Files.setPosixFilePermissions(realSub, PosixPathTrust.PRIVATE_DIR_PERMISSIONS)
        val subSidecar = realSub.resolve("sub.sha256")
        Files.writeString(subSidecar, "$validSha\n")
        Files.setPosixFilePermissions(subSidecar, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
        val linkDir = tempDir.resolve("link-sub")
        Files.createSymbolicLink(linkDir, realSub)
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageSpec.fromDigestFile(binary, linkDir.resolve("sub.sha256"))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageSpec.fromDigestFile(binary, linkDir.resolve("../good.sha256"))
        }

        // Directory instead of regular file rejected.
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageSpec.fromDigestFile(binary, realSub)
        }

        // World-writable sidecar rejected.
        val worldWritable = tempDir.resolve("world.sha256")
        Files.writeString(worldWritable, "$validSha\n")
        Files.setPosixFilePermissions(
            worldWritable,
            EnumSet.of(
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE,
                PosixFilePermission.OTHERS_WRITE,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageSpec.fromDigestFile(binary, worldWritable)
        }

        // Group-writable sidecar honors single-member UPG and rejects non-UPG / ACL / foreign UID.
        val groupWritable = tempDir.resolve("upg.sha256")
        Files.writeString(groupWritable, "$validSha\n")
        Files.setPosixFilePermissions(
            groupWritable,
            EnumSet.of(
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE,
                PosixFilePermission.GROUP_READ,
                PosixFilePermission.GROUP_WRITE,
            ),
        )
        val uid = PosixPathTrust.currentUid()
        val gid = PosixPathTrust.currentGid()
        val trustedUpg = ClasspathTrustContext(uid, gid, isSingleMemberUpg = true, hasNoPosixAccessAcl = { true })
        assertEquals(validSha, PortalNativeImageAttestation.readTrustedDigestFile(binary, groupWritable, trustedUpg))
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageAttestation.readTrustedDigestFile(binary, groupWritable, trustedUpg.copy(isSingleMemberUpg = false))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageAttestation.readTrustedDigestFile(binary, groupWritable, trustedUpg.copy(hasNoPosixAccessAcl = { false }))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageAttestation.readTrustedDigestFile(binary, goodSidecar, trustedUpg.copy(currentUid = uid + 1))
        }

        // Oversized (> 4 KiB) rejected.
        val hugeSidecar = tempDir.resolve("huge.sha256")
        Files.write(hugeSidecar, ByteArray(4_097) { 'a'.code.toByte() })
        Files.setPosixFilePermissions(hugeSidecar, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageSpec.fromDigestFile(binary, hugeSidecar)
        }

        // Malformed content: multiline, trailing blank line, bad hex, traversal, basename mismatch.
        val invalidContents =
            listOf(
                "",
                "\n",
                "$validSha\n$validSha\n",
                "$validSha\n\n",
                " $validSha\n",
                "$validSha \n",
                "${validSha.dropLast(1)}\n",
                "$validSha  other-worker\n",
                "$validSha  ../worker-bin\n",
                "$validSha  sub/worker-bin\n",
                "$validSha  sub\\worker-bin\n",
                "$validSha  ..\n",
                "$validSha  .\n",
                "$validSha single-space-invalid\n",
                "$validSha\r",
            )
        for ((index, raw) in invalidContents.withIndex()) {
            val bad = tempDir.resolve("bad-$index.sha256")
            Files.writeString(bad, raw)
            Files.setPosixFilePermissions(bad, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
            assertFailsWith<IllegalArgumentException>("Expected rejection for digest content: ${raw.replace("\n", "\\n")}") {
                PortalNativeImageSpec.fromDigestFile(binary, bad)
            }
        }
    }

    @Test
    fun `PortalIsolateConfig and Portals fail closed on typeAdapters and PortalHandle with Path A`(
        @TempDir tempDir: Path,
    ) {
        val spec = PortalNativeImageSpec(tempDir.resolve("worker"), validSha)

        // typeAdapters + nativeImage rejected in PortalIsolateConfig.
        val adapterErr =
            assertFailsWith<IllegalArgumentException> {
                PortalIsolateConfig(nativeImage = spec, typeAdapters = listOf(DummyAdapter()))
            }
        assertTrue("typeAdapters" in adapterErr.message.orEmpty(), adapterErr.message)

        // @PortalHandle contracts / return types / parameters (direct, inherited generic, and suspend) rejected with Path A.
        val nativeConfig = PortalIsolateConfig(nativeImage = spec)
        for (contract in listOf(
            SampleHandle::class.java,
            HandleReturningContract::class.java,
            HandleParamContract::class.java,
            InheritedGenericHandleContract::class.java,
            SuspendHandleContract::class.java,
            SuspendHandleParamContract::class.java,
            InheritedSuspendGenericHandleContract::class.java,
        )) {
            val err =
                assertFailsWith<IllegalArgumentException>("Expected Path A rejection for ${contract.simpleName}") {
                    Portals.isolate(contract, nativeConfig)
                }
            assertTrue("@PortalHandle" in err.message.orEmpty(), err.message)
        }

        // PortalBrokerPolicy validates expectedNativeSchemaFingerprint.
        assertFailsWith<IllegalArgumentException> {
            PortalBrokerPolicy(expectedNativeSchemaFingerprint = "not-a-fingerprint")
        }
        assertFailsWith<IllegalArgumentException> {
            PortalBrokerPolicy(expectedNativeSchemaFingerprint = validFp).validateLaunchPolicy(
                hasWorkerLaunch = false,
                hasIsolatedEndpoint = false,
                isStrictLaunch = true,
                hasScopedGrantRoots = false,
            )
        }
        val cmd =
            PortalNativeImageAttestation.buildCommand(
                binaryPath = spec.binaryPath,
                spec = spec,
                limits = PortalRuntimeLimits(),
                landlockCanary = null,
                allowScratchWrites = false,
                expectedSchemaFingerprint = validFp,
            )
        assertTrue(cmd.containsAll(listOf("--expected-schema-fingerprint", validFp)), cmd.toString())
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageAttestation.buildCommand(
                binaryPath = spec.binaryPath,
                spec = spec,
                limits = PortalRuntimeLimits(),
                landlockCanary = null,
                allowScratchWrites = false,
                expectedSchemaFingerprint = "sha256:UPPERCASE",
            )
        }
    }

    @Test
    fun `PortalWireSchema string overloads match Class overloads and PortalNativeImageElfCheck verifies ELF`(
        @TempDir tempDir: Path,
    ) {
        val runtimeSchema = RuntimeSchemaCompiler.compile(SamplePathAWireContract::class.java)
        val method = SamplePathAWireContract::class.java.getMethod("compute", Int::class.javaPrimitiveType, ByteArray::class.java, String::class.java)
        val expectedId = PortalWireSchema.methodId(SamplePathAWireContract::class.java, method)
        val stringId =
            PortalWireSchema.methodId(
                SamplePathAWireContract::class.java.name,
                "compute",
                listOf("int", "[B", "java.lang.String"),
            )
        assertEquals(expectedId, stringId)

        val descriptor =
            PortalWireMethodDescriptor(
                id = stringId,
                name = "compute",
                parameters =
                    listOf(
                        PortalWireParameterDescriptor("count", BoundaryTypes.Kind.IntT, false),
                        PortalWireParameterDescriptor("data", BoundaryTypes.Kind.BytesT, false),
                        PortalWireParameterDescriptor("label", BoundaryTypes.Kind.StringT, false),
                    ),
                reply = PortalWireReplyDescriptor(BoundaryTypes.Kind.StringT, false),
                exceptionTypeNames = emptyList(),
            )
        assertEquals(runtimeSchema.fingerprint, PortalWireSchema.fingerprint(SamplePathAWireContract::class.java.name, listOf(descriptor)))
        assertTrue(PortalWireSchema.isValidFingerprint(runtimeSchema.fingerprint))
        assertFalse(PortalWireSchema.isValidFingerprint("sha256:${"A".repeat(64)}"))
        assertFalse(PortalWireSchema.isValidFingerprint("sha256:1234"))
        assertEquals(8, BoundaryTypes.NULLABLE_ANNOTATION_NAMES.size)
        assertTrue(BoundaryTypes.isJdkForbiddenName("java.io.File"))
        assertFalse(BoundaryTypes.isJdkForbiddenName("com.example.MyDto"))

        // PortalNativeImageElfCheck shared verifier.
        val hostMachine = ElfDynamicDependencyParser.hostMachine()
        val elf = tempDir.resolve("worker-elf")
        Files.write(elf, buildSyntheticElf64(hostMachine, listOf("libc.so.6", "libz.so.1"), "/lib64/ld-linux-x86-64.so.2"))
        val parsed = PortalNativeImageElfCheck.verifyBinaryElf(elf, expectedMachine = hostMachine)
        assertEquals(setOf("libc.so.6", "libz.so.1"), parsed.needed)

        val badElf = tempDir.resolve("bad-interp-elf")
        Files.write(badElf, buildSyntheticElf64(hostMachine, listOf("libc.so.6"), "/tmp/evil.so"))
        assertFailsWith<IllegalArgumentException> {
            PortalNativeImageElfCheck.verifyBinaryElf(badElf, expectedMachine = hostMachine)
        }
    }

    private fun buildSyntheticElf64(
        machine: Int,
        needed: List<String>,
        interpreter: String?,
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
        buf.putShort(16, ElfDynamicDependencyParser.ET_EXEC.toShort())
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
            buf.putInt(base, type)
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
