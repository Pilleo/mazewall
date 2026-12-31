package dev.mazewall.enforcer.subprocess

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions

internal class ImmutablePathVerifierTest {
    @Test
    fun `parses proc status credentials and rejects CAP_SYS_PTRACE and CAP_DAC_OVERRIDE`() {
        val status =
            listOf(
                "Name:\tjava",
                "Uid:\t1000\t1000\t1000\t1000",
                "Gid:\t1000\t1000\t1000\t1000",
                "Groups:\t4 24 1000 ",
                "CapEff:\t0000000000000000",
            )
        val parsed = ImmutablePathVerifier.parseProcStatus(status)
        assertEquals(setOf(1000), parsed.uids)
        assertEquals(setOf(1000, 4, 24), parsed.gids)
        assertEquals(0L, parsed.capEff)
        ImmutablePathVerifier.verifyHostCapabilities(parsed)

        assertThrows<SecurityException> {
            ImmutablePathVerifier.verifyHostCapabilities(parsed.copy(capEff = 1L shl 19))
        }
        assertThrows<SecurityException> {
            ImmutablePathVerifier.verifyHostCapabilities(parsed.copy(capEff = 1L shl 1))
        }
        val dangerousBits = listOf(0, 1, 2, 3, 4, 5, 7, 19, 21, 27)
        for (bit in dangerousBits) {
            val mask = 1L shl bit
            assertThrows<SecurityException> {
                ImmutablePathVerifier.verifyHostCapabilities(parsed.copy(capEff = mask))
            }
            assertThrows<SecurityException> {
                ImmutablePathVerifier.verifyHostCapabilities(parsed.copy(capPrm = mask))
            }
            assertThrows<SecurityException> {
                ImmutablePathVerifier.verifyHostCapabilities(parsed.copy(capAmb = mask))
            }
        }
        val statusWithPrmAndAmb =
            ImmutablePathVerifier.parseProcStatus(
                status + listOf("CapPrm:\t0000000000200000", "CapAmb:\t0000000000000008"),
            )
        assertEquals(1L shl 21, statusWithPrmAndAmb.capPrm)
        assertEquals(1L shl 3, statusWithPrmAndAmb.capAmb)
        assertThrows<SecurityException> {
            ImmutablePathVerifier.verifyHostCapabilities(statusWithPrmAndAmb)
        }
        assertThrows<IllegalArgumentException> {
            ImmutablePathVerifier.parseProcStatus(listOf("Name:\tjava"))
        }
    }

    @Test
    fun `rejects host-owned paths and symlinks but accepts foreign non-writable trees or read-only mounts`(
        @TempDir tempDir: Path,
    ) {
        val regular = Files.writeString(tempDir.resolve("tool"), "elf")
        val link = Files.createSymbolicLink(tempDir.resolve("tool-link"), regular)
        val attrs = Files.readAttributes(regular, "unix:uid,gid")
        val ownerUid = (attrs.getValue("uid") as Number).toInt()
        val ownerGid = (attrs.getValue("gid") as Number).toInt()

        val sameOwnerIdentity = HostIdentity(uids = setOf(ownerUid), gids = setOf(ownerGid), capEff = 0L)
        assertThrows<SecurityException> {
            ImmutablePathVerifier.verifyImmutablePathTree(regular, sameOwnerIdentity, allowDirectory = false)
        }

        val foreignIdentity = HostIdentity(uids = setOf(ownerUid + 9999), gids = setOf(ownerGid + 9999), capEff = 0L)
        Files.setPosixFilePermissions(regular, PosixFilePermissions.fromString("rwxr-xr-x"))
        // `/tmp` ancestor is world-writable; treat `/tmp` and temp ancestors as simulated RO mount to test leaf & group/world modes cleanly
        val verified =
            ImmutablePathVerifier.verifyImmutablePathTree(
                path = regular,
                identity = foreignIdentity,
                allowDirectory = false,
                readOnlyMountProbe = { !it.startsWith(regular) },
                writableProbe = { false },
            )
        ImmutablePathVerifier.verifyFileIdentityUnchanged(regular, verified)

        // Real root-owned /usr/bin/echo succeeds against non-root foreign identity
        val systemEcho = Path.of("/bin/echo").toRealPath()
        val echoUid = (Files.getAttribute(systemEcho, "unix:uid") as Number).toInt()
        if (echoUid != ownerUid) {
            ImmutablePathVerifier.verifyImmutablePathTree(
                path = systemEcho,
                identity = sameOwnerIdentity,
                allowDirectory = false,
                readOnlyMountProbe = { false },
                writableProbe = { false },
            )
        }

        val replaced = Files.writeString(tempDir.resolve("replacement"), "new")
        assertThrows<IllegalStateException> {
            ImmutablePathVerifier.verifyFileIdentityUnchanged(replaced, verified)
        }
        assertThrows<IllegalStateException> {
            ImmutablePathVerifier.verifyFileIdentityUnchanged(link, verified)
        }

        // World-writable fails unless mounted read-only.
        Files.setPosixFilePermissions(regular, PosixFilePermissions.fromString("rwxrwxrwx"))
        assertThrows<SecurityException> {
            ImmutablePathVerifier.verifyImmutablePathTree(
                regular,
                foreignIdentity,
                readOnlyMountProbe = { !it.startsWith(regular) },
                writableProbe = { false },
            )
        }
        ImmutablePathVerifier.verifyImmutablePathTree(regular, foreignIdentity, readOnlyMountProbe = { true }, writableProbe = { false })

        // Group-writable matching host GID fails.
        Files.setPosixFilePermissions(regular, PosixFilePermissions.fromString("rwxrwxr-x"))
        val sameGroupForeignUid = HostIdentity(uids = setOf(ownerUid + 9999), gids = setOf(ownerGid), capEff = 0L)
        assertThrows<SecurityException> {
            ImmutablePathVerifier.verifyImmutablePathTree(
                regular,
                sameGroupForeignUid,
                readOnlyMountProbe = { !it.startsWith(regular) },
                writableProbe = { false },
            )
        }
    }
}
