@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal

import dev.mazewall.platform.subprocess.ElfDynamicDependencyParser
import dev.mazewall.portal.internal.PortalNativeImageAttestation
import dev.mazewall.portal.internal.PortalNativeLibraryBundle
import dev.mazewall.portal.spi.ClasspathTrustContext
import dev.mazewall.portal.spi.PosixPathTrust
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.ModuleAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ModuleDesc
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

internal class PortalNativeLibraryStagingTest {
    private val validSha = "a".repeat(64)

    @Test
    fun `resolveStagingParent checks trusted ancestor before creating fallback dir and verifies 0700 non-symlink`(
        @TempDir tempDir: Path,
    ) {
        val uid = PosixPathTrust.currentUid()
        val spec =
            PortalNativeLibrarySpec
                .builder("com.example.adapter", tempDir.resolve("adapter.jar"), validSha)
                .addLibrary(PortalNativeLibraryArtifact("libdemo.so", tempDir.resolve("libdemo.so"), validSha))
                .build()

        // Untrusted group-writable tmpDir must fail BEFORE creating mazewall-portal-native-$uid.
        val untrustedTmp = Files.createDirectory(tempDir.resolve("untrusted-tmp"))
        Files.setPosixFilePermissions(untrustedTmp, PosixFilePermissions.fromString("rwxrwx---"))
        val expectedUntrustedChild = untrustedTmp.resolve("mazewall-portal-native-$uid")
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.resolveStagingParent(spec, uid, tmpDir = untrustedTmp)
        }
        assertFalse(
            Files.exists(expectedUntrustedChild, NOFOLLOW_LINKS),
            "fallback directory must not be created under an untrusted parent",
        )

        // Trusted tmpDir creates mazewall-portal-native-$uid with exact mode 0700.
        val trustedTmp = Files.createDirectory(tempDir.resolve("trusted-tmp"), PosixPathTrust.privateDirectoryAttributes())
        val created = PortalNativeLibraryBundle.resolveStagingParent(spec, uid, tmpDir = trustedTmp)
        assertEquals(trustedTmp.resolve("mazewall-portal-native-$uid"), created)
        assertTrue(Files.isDirectory(created, NOFOLLOW_LINKS))
        assertEquals(PosixPathTrust.PRIVATE_DIR_MODE, PosixPathTrust.unixMode(created) and PosixPathTrust.FULL_MODE_MASK)

        // Reuse of existing 0700 owner directory succeeds.
        assertEquals(created, PortalNativeLibraryBundle.resolveStagingParent(spec, uid, tmpDir = trustedTmp))

        // Relaxed 0755 mode on existing fallback dir fails closed.
        Files.setPosixFilePermissions(created, PosixFilePermissions.fromString("rwxr-xr-x"))
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.resolveStagingParent(spec, uid, tmpDir = trustedTmp)
        }

        // Pre-existing symlink fallback fails closed.
        Files.delete(created)
        val decoy = Files.createDirectory(tempDir.resolve("decoy"), PosixPathTrust.privateDirectoryAttributes())
        Files.createSymbolicLink(created, decoy)
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.resolveStagingParent(spec, uid, tmpDir = trustedTmp)
        }
    }

    @Test
    fun `verifyAndStage accepts single-member UPG 0664 files in 0775 dirs without POSIX ACL and rejects non-UPG, ACL, or world-writable`(
        @TempDir tempDir: Path,
    ) {
        val uid = PosixPathTrust.currentUid()
        val gid = PosixPathTrust.currentGid()
        val hostMachine = ElfDynamicDependencyParser.hostMachine()
        val stagingParent = Files.createDirectory(tempDir.resolve("staging-parent"), PosixPathTrust.privateDirectoryAttributes())
        val upgDir = Files.createDirectory(tempDir.resolve("upg-build-dir"))
        Files.setPosixFilePermissions(upgDir, PosixFilePermissions.fromString("rwxrwxr-x")) // 0775

        val soPath = upgDir.resolve("libupg.so")
        Files.write(soPath, buildMinimalElf64Dyn(hostMachine))
        Files.setPosixFilePermissions(soPath, PosixFilePermissions.fromString("rw-rw-r--")) // 0664
        val soSha = PortalNativeImageAttestation.computeSha256(soPath)

        val adapterJar = upgDir.resolve("upg-adapter.jar")
        writeExplicitAdapterJar(adapterJar, "com.example.upgadapter")
        Files.setPosixFilePermissions(adapterJar, PosixFilePermissions.fromString("rw-rw-r--")) // 0664
        val adapterSha = PortalNativeImageAttestation.computeSha256(adapterJar)

        val spec =
            PortalNativeLibrarySpec
                .builder("com.example.upgadapter", adapterJar, adapterSha)
                .addLibrary(PortalNativeLibraryArtifact("libupg.so", soPath, soSha))
                .stagingParentDirectory(stagingParent)
                .build()

        // Single-member UPG with no POSIX ACL succeeds and seals staged copies to 0500/0400.
        val upgTrust = ClasspathTrustContext(uid, gid, isSingleMemberUpg = true, hasNoPosixAccessAcl = { true })
        val staged = PortalNativeLibraryBundle.verifyAndStage(spec, expectedUid = uid, expectedMachine = hostMachine, trust = upgTrust)
        try {
            PortalNativeLibraryBundle.verifyPinnedStagingDir(staged.stagingDir, uid)
            assertEquals(1, staged.stagedLibraries.size)
        } finally {
            PortalNativeLibraryBundle.deleteStagedDir(staged.stagingDir)
        }

        // Non-UPG group-writable fails closed.
        val nonUpgTrust = ClasspathTrustContext(uid, gid, isSingleMemberUpg = false, hasNoPosixAccessAcl = { true })
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyAndStage(spec, expectedUid = uid, expectedMachine = hostMachine, trust = nonUpgTrust)
        }

        // UPG with POSIX access ACL present fails closed.
        val aclTrust = ClasspathTrustContext(uid, gid, isSingleMemberUpg = true, hasNoPosixAccessAcl = { false })
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyAndStage(spec, expectedUid = uid, expectedMachine = hostMachine, trust = aclTrust)
        }

        // World-writable 0666 source file fails closed even under UPG.
        Files.setPosixFilePermissions(soPath, PosixFilePermissions.fromString("rw-rw-rw-"))
        assertFailsWith<IllegalArgumentException> {
            PortalNativeLibraryBundle.verifyAndStage(spec, expectedUid = uid, expectedMachine = hostMachine, trust = upgTrust)
        }
    }

    private fun writeExplicitAdapterJar(
        jarPath: Path,
        moduleName: String,
    ) {
        val moduleInfo =
            ClassFile.of().build(ClassDesc.ofInternalName("module-info")) { cb ->
                cb.withFlags(ClassFile.ACC_MODULE)
                cb.with(
                    ModuleAttribute.of(ModuleDesc.of(moduleName)) { mb ->
                        mb.requires(ModuleDesc.of("java.base"), ClassFile.ACC_MANDATED, null)
                    },
                )
            }
        val manifest = Manifest().apply { mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0" }
        JarOutputStream(Files.newOutputStream(jarPath), manifest).use { jos ->
            jos.putNextEntry(JarEntry("module-info.class"))
            jos.write(moduleInfo)
            jos.closeEntry()
        }
    }

    private fun buildMinimalElf64Dyn(machine: Int): ByteArray {
        val strtabBytes = byteArrayOf(0)
        val dynEntries = listOf(5L to 0x2000L, 10L to 1L, 0L to 0L)
        val ehdrSize = 64
        val phdrSize = 56
        val phnum = 3
        val dynOffset = (ehdrSize + phdrSize * phnum).toLong()
        val dynSize = (dynEntries.size * 16).toLong()
        val strtabOffset = dynOffset + dynSize
        val buf = ByteBuffer.allocate((strtabOffset + strtabBytes.size).toInt()).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(0, 0x7F.toByte())
        buf.put(1, 'E'.code.toByte())
        buf.put(2, 'L'.code.toByte())
        buf.put(3, 'F'.code.toByte())
        buf.put(4, 2.toByte())
        buf.put(5, 1.toByte())
        buf.put(6, 1.toByte())
        buf.putShort(16, ElfDynamicDependencyParser.ET_DYN.toShort())
        buf.putShort(18, machine.toShort())
        buf.putInt(20, 1)
        buf.putLong(32, ehdrSize.toLong())
        buf.putShort(52, ehdrSize.toShort())
        buf.putShort(54, phdrSize.toShort())
        buf.putShort(56, phnum.toShort())

        fun writePhdr(
            idx: Int,
            type: Int,
            offset: Long,
            vaddr: Long,
            size: Long,
        ) {
            val base = ehdrSize + idx * phdrSize
            buf.putInt(base + 0, type)
            buf.putLong(base + 8, offset)
            buf.putLong(base + 16, vaddr)
            buf.putLong(base + 24, vaddr)
            buf.putLong(base + 32, size)
            buf.putLong(base + 40, size)
        }
        writePhdr(0, 1, strtabOffset, 0x2000L, strtabBytes.size.toLong())
        writePhdr(1, 1, dynOffset, 0x1000L, dynSize)
        writePhdr(2, 2, dynOffset, 0x1000L, dynSize)
        var pos = dynOffset.toInt()
        for ((tag, value) in dynEntries) {
            buf.putLong(pos, tag)
            buf.putLong(pos + 8, value)
            pos += 16
        }
        buf.position(strtabOffset.toInt())
        buf.put(strtabBytes)
        return buf.array()
    }
}
