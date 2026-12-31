@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.spi

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.portal.PortalContainmentPolicy
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

internal class UserPrivateGroupTrustTest {
    private val validNss =
        """
        # local databases only
        passwd:         files systemd
        group:          files [SUCCESS=return] systemd
        hosts:          files dns
        """.trimIndent()
    private val validPasswd =
        """
        root:x:0:0:root:/root:/bin/bash
        alice:x:1000:1000:Alice:/home/alice:/bin/bash
        bob:x:1001:1001:Bob:/home/bob:/bin/bash
        """.trimIndent()
    private val validGroup =
        """
        root:x:0:
        alice:x:1000:
        bob:x:1001:
        """.trimIndent()

    @Test
    fun `accepts valid single-member User Private Group`() {
        assertTrue(
            UserPrivateGroupTrust.isSingleMemberUserPrivateGroup(
                uid = 1000L,
                gid = 1000L,
                nsswitchContent = validNss,
                passwdContent = validPasswd,
                groupContent = validGroup,
            ),
        )
        assertTrue(
            UserPrivateGroupTrust.isSingleMemberUserPrivateGroup(
                uid = 1000L,
                gid = 1000L,
                nsswitchContent = null,
                passwdContent = validPasswd,
                groupContent = "root:x:0:\nalice:x:1000:alice\nbob:x:1001:\n",
            ),
        )
    }

    @Test
    fun `rejects root, shared groups, mismatched names, non-local NSS, and malformed records`() {
        assertFalse(UserPrivateGroupTrust.isSingleMemberUserPrivateGroup(0L, 0L, validNss, validPasswd, validGroup))
        assertFalse(UserPrivateGroupTrust.isSingleMemberUserPrivateGroup(1000L, 0L, validNss, validPasswd, validGroup))
        assertFalse(UserPrivateGroupTrust.isSingleMemberUserPrivateGroup(1000L, 1000L, validNss, null, validGroup))
        assertFalse(UserPrivateGroupTrust.isSingleMemberUserPrivateGroup(1000L, 1000L, validNss, validPasswd, null))

        // Shared primary gid in /etc/passwd.
        assertFalse(
            UserPrivateGroupTrust.isSingleMemberUserPrivateGroup(
                uid = 1000L,
                gid = 1000L,
                nsswitchContent = validNss,
                passwdContent = "$validPasswd\ncharlie:x:1002:1000:C:/home/c:/bin/bash\n",
                groupContent = validGroup,
            ),
        )
        // Shared supplementary member in /etc/group.
        assertFalse(
            UserPrivateGroupTrust.isSingleMemberUserPrivateGroup(
                uid = 1000L,
                gid = 1000L,
                nsswitchContent = validNss,
                passwdContent = validPasswd,
                groupContent = "root:x:0:\nalice:x:1000:bob\n",
            ),
        )
        // Group name differs from user name.
        assertFalse(
            UserPrivateGroupTrust.isSingleMemberUserPrivateGroup(
                uid = 1000L,
                gid = 1000L,
                nsswitchContent = validNss,
                passwdContent = validPasswd,
                groupContent = "root:x:0:\nstaff:x:1000:\n",
            ),
        )
        // Non-local NSS sources, duplicate db lines, unmatched bracket.
        for (badNss in listOf(
            "passwd: files sss\ngroup: files\n",
            "passwd: files\ngroup: files ldap\n",
            "passwd: compat\ngroup: files\n",
            "passwd: files\ngroup: files winbind\n",
            "passwd: files\npasswd: systemd\ngroup: files\n",
            "passwd: files [SUCCESS=return\ngroup: files\n",
            "passwd: files\ngroup: files\ninitgroups: files sss\n",
        )) {
            assertFalse(
                UserPrivateGroupTrust.isSingleMemberUserPrivateGroup(1000L, 1000L, badNss, validPasswd, validGroup),
                badNss,
            )
        }
        // NIS +/- lines and malformed field counts.
        assertFalse(
            UserPrivateGroupTrust.isSingleMemberUserPrivateGroup(
                1000L,
                1000L,
                validNss,
                "$validPasswd\n+::::::\n",
                validGroup,
            ),
        )
        assertFalse(
            UserPrivateGroupTrust.isSingleMemberUserPrivateGroup(
                1000L,
                1000L,
                validNss,
                "broken:passwd:line\n",
                validGroup,
            ),
        )
        assertFalse(
            UserPrivateGroupTrust.isSingleMemberUserPrivateGroup(
                1000L,
                1000L,
                validNss,
                validPasswd,
                "root:x:0:\nalice:x:1000\n",
            ),
        )
    }

    @Test
    fun `hasNoPosixAccessAcl fails closed on everything except ENODATA`() {
        val sample = Path.of("/tmp/sample.jar")
        assertFalse(
            UserPrivateGroupTrust.hasNoPosixAccessAcl(
                sample,
                fakeEngine(LinuxNative.SyscallResult.Success(28L)),
            ),
        )
        assertTrue(
            UserPrivateGroupTrust.hasNoPosixAccessAcl(
                sample,
                fakeEngine(LinuxNative.SyscallResult.Error(NativeConstants.ENODATA, -1L)),
            ),
        )
        assertFalse(
            UserPrivateGroupTrust.hasNoPosixAccessAcl(
                sample,
                fakeEngine(LinuxNative.SyscallResult.Error(NativeConstants.EOPNOTSUPP, -1L)),
            ),
        )
        assertFalse(
            UserPrivateGroupTrust.hasNoPosixAccessAcl(
                sample,
                fakeEngine(LinuxNative.SyscallResult.Error(NativeConstants.ENOSYS, -1L)),
            ),
        )
    }

    @Test
    fun `classpath validation enforces UPG, ACL, gid, uid, and setgid checks`(
        @TempDir tempDir: Path,
    ) {
        val currentUid = PosixPathTrust.currentUid()
        val currentGid = PosixPathTrust.currentGid()
        val groupWritableDir = Files.createDirectory(tempDir.resolve("upg-dir"))
        Files.setPosixFilePermissions(groupWritableDir, PosixFilePermissions.fromString("rwxrwxr-x"))
        val groupWritableJar = writeValidJar(groupWritableDir.resolve("lib.jar"), "rw-rw-r--")

        val upgTrust =
            ClasspathTrustContext(
                currentUid = currentUid,
                currentGid = currentGid,
                isSingleMemberUpg = true,
                hasNoPosixAccessAcl = { true },
            )
        val sharedGroupTrust = upgTrust.copy(isSingleMemberUpg = false)
        val aclPresentTrust = upgTrust.copy(hasNoPosixAccessAcl = { false })
        val wrongGidTrust = upgTrust.copy(currentGid = currentGid + 1L)
        val wrongUidTrust = upgTrust.copy(currentUid = currentUid + 1L)

        // Single-member UPG without POSIX ACLs accepts 0664 JAR under 0775 parent.
        assertEquals(
            listOf(groupWritableJar.toRealPath()),
            RawPortalClasspathValidation.validateWorkerRuntimeClasspath(
                listOf(groupWritableJar),
                PortalContainmentPolicy.LinuxKernelStrict,
                upgTrust,
            ),
        )
        assertEquals(
            listOf(groupWritableJar.toRealPath()),
            RawPortalClasspathValidation.validateHandlerClasspath(
                listOf(groupWritableJar),
                PortalContainmentPolicy.LinuxKernelStrict,
                upgTrust,
            ),
        )

        // Shared group, POSIX ACLs, mismatched gid, or foreign uid must fail closed for both APIs.
        for (untrusted in listOf(sharedGroupTrust, aclPresentTrust, wrongGidTrust, wrongUidTrust)) {
            assertFailsWith<IllegalArgumentException> {
                RawPortalClasspathValidation.validateWorkerRuntimeClasspath(
                    listOf(groupWritableJar),
                    PortalContainmentPolicy.LinuxKernelStrict,
                    untrusted,
                )
            }
            assertFailsWith<IllegalArgumentException> {
                RawPortalClasspathValidation.validateHandlerClasspath(
                    listOf(groupWritableJar),
                    PortalContainmentPolicy.LinuxKernelStrict,
                    untrusted,
                )
            }
        }

        // setgid + group-writable must fail closed even under a valid single-member UPG.
        val setgidJar = writeValidJar(tempDir.resolve("setgid.jar"), "rw-rw-r--")
        Files.setAttribute(setgidJar, "unix:mode", 0b010_110_110_100)
        assertFailsWith<IllegalArgumentException> {
            RawPortalClasspathValidation.validateWorkerRuntimeClasspath(
                listOf(setgidJar),
                PortalContainmentPolicy.LinuxKernelStrict,
                upgTrust,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            RawPortalClasspathValidation.validateHandlerClasspath(
                listOf(setgidJar),
                PortalContainmentPolicy.LinuxKernelStrict,
                upgTrust,
            )
        }

        // Root with GROUP_WRITE is never treated as a UPG.
        val rootSnapshot =
            PosixPathTrust.UnixPathSnapshot(
                uid = PosixPathTrust.ROOT_UID,
                gid = PosixPathTrust.ROOT_UID,
                mode = 0b110_110_100,
                isDirectory = false,
                isSymbolicLink = false,
            )
        assertFalse(UserPrivateGroupTrust.isTrustedUpgGroupWritable(groupWritableJar, rootSnapshot, upgTrust))
    }

    @Test
    fun `CrossPlatformDevOnly and validateHandlerClasspathForWorker enforce expected boundaries`(
        @TempDir tempDir: Path,
    ) {
        val explodedDir = Files.createDirectory(tempDir.resolve("classes"))
        val validJar = writeValidJar(tempDir.resolve("valid.jar"), "rw-r--r--")
        val groupWritableJar = writeValidJar(tempDir.resolve("gw.jar"), "rw-rw-r--")
        val worldWritableJar = writeValidJar(tempDir.resolve("ww.jar"), "rw-r--rw-")
        val setgidJar = writeValidJar(tempDir.resolve("sgid.jar"), "rw-rw-r--")
        Files.setAttribute(setgidJar, "unix:mode", 0b010_110_110_100)

        assertEquals(
            listOf(explodedDir.toRealPath()),
            RawPortalClasspathValidation.validateWorkerRuntimeClasspath(
                listOf(explodedDir),
                PortalContainmentPolicy.CrossPlatformDevOnly,
            ),
        )
        assertEquals(
            listOf(validJar.toRealPath()),
            RawPortalClasspathValidation.validateWorkerRuntimeClasspath(
                listOf(validJar),
                PortalContainmentPolicy.CrossPlatformDevOnly,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            RawPortalClasspathValidation.validateWorkerRuntimeClasspath(
                listOf(worldWritableJar),
                PortalContainmentPolicy.CrossPlatformDevOnly,
            )
        }

        assertEquals(
            listOf(validJar.toRealPath()),
            RawPortalClasspathValidation.validateHandlerClasspathForWorker(listOf(validJar)),
        )
        assertEquals(
            listOf(groupWritableJar.toRealPath()),
            RawPortalClasspathValidation.validateHandlerClasspathForWorker(listOf(groupWritableJar)),
        )
        assertFailsWith<IllegalArgumentException> {
            RawPortalClasspathValidation.validateHandlerClasspathForWorker(listOf(worldWritableJar))
        }
        assertFailsWith<IllegalArgumentException> {
            RawPortalClasspathValidation.validateHandlerClasspathForWorker(listOf(setgidJar))
        }
    }

    private fun writeValidJar(
        path: Path,
        posixMode: String,
    ): Path {
        JarOutputStream(Files.newOutputStream(path)).use { out ->
            out.putNextEntry(JarEntry("marker.txt"))
            out.write("ok".toByteArray(Charsets.UTF_8))
            out.closeEntry()
        }
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(posixMode))
        return path
    }

    private fun fakeEngine(result: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>): NativeEngine {
        val fakeFs =
            object : NativeFileSystem by LinuxNative.fileSystem {
                override fun getExtendedAttributeSize(
                    path: ManagedSegment,
                    name: ManagedSegment,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = result
            }
        return object : NativeEngine by LinuxNative {
            override val fileSystem: NativeFileSystem = fakeFs
        }
    }
}
