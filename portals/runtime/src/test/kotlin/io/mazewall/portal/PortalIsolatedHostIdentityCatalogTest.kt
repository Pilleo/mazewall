package io.mazewall.portal

import io.mazewall.portal.internal.PortalIsolatedHostIdentityCatalog
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.nio.file.Files
import java.nio.file.Path
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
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
