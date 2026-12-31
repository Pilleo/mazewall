package dev.mazewall.portal

import dev.mazewall.portal.internal.PortalIsolatedHostIdentityCatalog
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.io.IOException
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.Path
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PortalIsolatedHostIdentityCatalogTest {
    @TempDir
    lateinit var tempDir: Path

    @ParameterizedTest(name = "isAvailable returns {3} ({0})")
    @MethodSource("availabilityCases")
    fun `isAvailable checks passwd group and procfs status fail-closed`(
        label: String,
        uid: Long,
        gid: Long,
        expected: Boolean,
    ) {
        val procRoot = tempDir.resolve("proc-$label")
        val passwd = tempDir.resolve("passwd-$label")
        val group = tempDir.resolve("group-$label")

        Files.createDirectories(procRoot.resolve("self"))
        Files.createDirectories(procRoot.resolve("9999")) // missing status -> skipped
        Files.createDirectories(procRoot.resolve("100"))
        Files.writeString(
            procRoot.resolve("100/status"),
            "Name:\tworker\nUid:\t5001\t5001\t5001\t5001\nGid:\t6001\t6001\t6001\t6001\n",
        )
        Files.writeString(passwd, "\n# comment\nroot:x:0:0:root:/root:/bin/sh\nsvc:x:4001:4001::/:/sbin/nologin\n")
        Files.writeString(group, "\n# comment\nroot:x:0:\nsvcgrp:x:4002:\n")

        assertEquals(
            expected,
            PortalIsolatedHostIdentityCatalog.isAvailable(uid, gid, procRoot, passwd, group),
            label,
        )
    }

    @ParameterizedTest(name = "rejects malformed identity database ({0})")
    @MethodSource("malformedDatabases")
    fun `rejects malformed passwd or group files`(
        label: String,
        passwdContent: String,
        groupContent: String,
    ) {
        val procRoot = tempDir.resolve("proc-bad-$label")
        val passwd = tempDir.resolve("passwd-bad-$label")
        val group = tempDir.resolve("group-bad-$label")
        Files.createDirectories(procRoot)
        Files.writeString(passwd, passwdContent)
        Files.writeString(group, groupContent)

        val failure = assertFailsWith<IllegalArgumentException>(label) {
            PortalIsolatedHostIdentityCatalog.isAvailable(9001L, 9002L, procRoot, passwd, group)
        }
        assertTrue(failure.message.orEmpty().contains("malformed"), failure.message)
    }

    @org.junit.jupiter.api.Test
    fun `checks all four uid gid columns supplementary groups task threads and raced ESRCH while failing closed on EACCES`() {
        val procRoot = tempDir.resolve("proc-extended")
        val passwd = tempDir.resolve("passwd-extended")
        val group = tempDir.resolve("group-extended")
        Files.writeString(passwd, "root:x:0:0:root:/root:/bin/sh\n")
        Files.writeString(group, "root:x:0:\n")
        Files.createDirectories(procRoot.resolve("100/task/101"))
        Files.writeString(
            procRoot.resolve("100/status"),
            "Name:\tworker\nUid:\t5001\t5002\t5003\t5004\nGid:\t6001\t6002\t6003\t6004\nGroups:\t7001 7002\n",
        )
        Files.writeString(
            procRoot.resolve("100/task/101/status"),
            "Name:\tthread\nUid:\t5001\t5001\t5001\t5009\nGid:\t6001\t6001\t6001\t6009\nGroups:\t7009\n",
        )

        for (usedUid in listOf(5001L, 5002L, 5003L, 5004L, 5009L)) {
            assertFalse(PortalIsolatedHostIdentityCatalog.isAvailable(usedUid, 9999L, procRoot, passwd, group))
        }
        for (usedGid in listOf(6001L, 6002L, 6003L, 6004L, 6009L, 7001L, 7002L, 7009L)) {
            assertFalse(PortalIsolatedHostIdentityCatalog.isAvailable(9999L, usedGid, procRoot, passwd, group))
        }
        assertTrue(PortalIsolatedHostIdentityCatalog.isAvailable(9999L, 9998L, procRoot, passwd, group))

        assertTrue(
            PortalIsolatedHostIdentityCatalog.isAvailable(9999L, 9998L, procRoot, passwd, group) { path ->
                throw java.nio.file.NoSuchFileException(path.toString())
            },
        )
        assertFailsWith<AccessDeniedException> {
            PortalIsolatedHostIdentityCatalog.isAvailable(9999L, 9998L, procRoot, passwd, group) { path ->
                throw AccessDeniedException(path.toString())
            }
        }
        assertFailsWith<IOException> {
            PortalIsolatedHostIdentityCatalog.isAvailable(9999L, 9998L, procRoot, passwd, group) {
                throw IOException("persistent disk failure")
            }
        }
    }

    private companion object {
        @JvmStatic
        fun availabilityCases(): Stream<Arguments> =
            Stream.of(
                Arguments.of("available", 9001L, 9002L, true),
                Arguments.of("uid-in-passwd", 4001L, 9002L, false),
                Arguments.of("gid-in-group", 9001L, 4002L, false),
                Arguments.of("uid-in-proc", 5001L, 9002L, false),
                Arguments.of("gid-in-proc", 9001L, 6001L, false),
            )

        @JvmStatic
        fun malformedDatabases(): Stream<Arguments> =
            Stream.of(
                Arguments.of("passwd-too-few-columns", "broken:line\n", "ok:x:0:\n"),
                Arguments.of("passwd-non-numeric-uid", "svc:x:abc:0::/:/bin/sh\n", "ok:x:0:\n"),
                Arguments.of("group-too-few-columns", "ok:x:0:0::/:/bin/sh\n", "broken:x\n"),
                Arguments.of("group-non-numeric-gid", "ok:x:0:0::/:/bin/sh\n", "grp:x:notnum:\n"),
            )
    }
}
