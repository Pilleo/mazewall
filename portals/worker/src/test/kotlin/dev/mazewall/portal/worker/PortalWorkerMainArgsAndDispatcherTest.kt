package dev.mazewall.portal.worker

import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.spi.PortalWorkerArgs
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.PortalWorkerReady
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.UUID
import java.util.stream.Stream
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PortalWorkerMainArgsAndDispatcherTest {
    @ParameterizedTest(name = "parsePreExecArgs valid ({0})")
    @MethodSource("validPreExecCases")
    internal fun `parsePreExecArgs parses valid flag combinations`(
        label: String,
        args: Array<String>,
        expected: PortalWorkerMain.PreExecMode,
    ) {
        assertEquals(expected, PortalWorkerMain.parsePreExecArgs(args), label)
    }

    @ParameterizedTest(name = "parsePreExecArgs rejects ({0})")
    @MethodSource("invalidPreExecCases")
    fun `parsePreExecArgs rejects invalid flag combinations`(
        label: String,
        args: Array<String>,
    ) {
        assertFailsWith<IllegalArgumentException>(label) {
            PortalWorkerMain.parsePreExecArgs(args)
        }
    }

    @ParameterizedTest(name = "isolatedLaunchId valid ({0})")
    @MethodSource("validIsolatedLaunchIds")
    fun `isolatedLaunchId parses absent or valid UUID`(
        label: String,
        args: Array<String>,
        expected: UUID?,
    ) {
        assertEquals(expected, PortalWorkerMain.isolatedLaunchId(args), label)
    }

    @ParameterizedTest(name = "isolatedLaunchId rejects ({0})")
    @MethodSource("invalidIsolatedLaunchIds")
    fun `isolatedLaunchId rejects missing malformed or duplicate flags`(
        label: String,
        args: Array<String>,
    ) {
        assertFailsWith<IllegalArgumentException>(label) {
            PortalWorkerMain.isolatedLaunchId(args)
        }
    }

    @ParameterizedTest(name = "parseAuditCanary valid ({0})")
    @MethodSource("validAuditCanaryCases")
    fun `parseAuditCanary parses absent or valid path`(
        label: String,
        args: Array<String>,
        expected: Path?,
    ) {
        assertEquals(expected, PortalWorkerMain.parseAuditCanary(args), label)
    }

    @ParameterizedTest(name = "parseAuditCanary rejects ({0})")
    @MethodSource("invalidAuditCanaryCases")
    fun `parseAuditCanary rejects missing flag-like or duplicate paths`(
        label: String,
        args: Array<String>,
    ) {
        assertFailsWith<IllegalArgumentException>(label) {
            PortalWorkerMain.parseAuditCanary(args)
        }
    }

    @ParameterizedTest(name = "parseIdleTimeoutMs valid ({0})")
    @MethodSource("validIdleTimeouts")
    fun `parseIdleTimeoutMs defaults missing or non-numeric values and accepts positive numbers`(
        label: String,
        raw: String?,
        expected: Long,
    ) {
        assertEquals(expected, PortalWorkerMain.parseIdleTimeoutMs(raw), label)
    }

    @ParameterizedTest(name = "parseIdleTimeoutMs rejects ({0})")
    @MethodSource("invalidIdleTimeouts")
    fun `parseIdleTimeoutMs rejects zero and negative values`(raw: String) {
        assertFailsWith<IllegalArgumentException> {
            PortalWorkerMain.parseIdleTimeoutMs(raw)
        }
    }

    @Test
    fun `verifyAuditCanary rejects readable file and accepts unreadable file`(
        @TempDir dir: Path,
    ) {
        val canary = dir.resolve("audit-canary")
        Files.writeString(canary, "secret")
        val readableFailure = assertFailsWith<IllegalStateException> {
            PortalWorkerMain.verifyAuditCanary(canary)
        }
        assertTrue(readableFailure.message.orEmpty().contains("unexpectedly readable"))

        val original = Files.getPosixFilePermissions(canary)
        Files.setPosixFilePermissions(canary, PosixFilePermissions.fromString("---------"))
        try {
            if (!Files.isReadable(canary)) {
                PortalWorkerMain.verifyAuditCanary(canary)
            }
        } finally {
            Files.setPosixFilePermissions(canary, original)
        }
    }

    @Test
    fun `RequiredStartup converts all fields to PortalWorkerReady`() {
        val generation = PortalWorkerGeneration(inputs = "in", manifests = "man", runtime = "rt")
        val startup = PortalWorkerMain.RequiredStartup(
            session = "0123456789abcdef0123456789abcdef",
            pid = 4242L,
            generation = generation,
            launchIdentity = "launch-id",
            resources = "rlimits",
            isolatedLaunch = null,
            deadline = Deadline.afterMillis(5_000),
        )
        val ready = startup.toReady(PortalWorkerReady.BASELINE)
        assertEquals("0123456789abcdef0123456789abcdef", ready.session)
        assertEquals(4242L, ready.childPid)
        assertEquals(generation, ready.generation)
        assertEquals("launch-id", ready.launch)
        assertEquals("rlimits", ready.resources)
        assertNull(ready.isolatedLaunch)
        assertEquals(PortalWorkerReady.BASELINE, ready.policyBaseline)
    }

    @Test
    fun `createWorkerDispatcher handles echo rejects unknown generated method and checks canary`(
        @TempDir dir: Path,
    ) {
        val dispatcher = PortalWorkerMain.createWorkerDispatcher(
            rawConfig = null,
            group = null,
            auditCanary = null,
            maxResponseBytes = 4096,
            onRawHandle = {},
        )
        assertContentEquals(byteArrayOf(1, 2, 3), dispatcher.dispatch(PortalMethod.Echo, byteArrayOf(1, 2, 3), emptyList()))
        assertFailsWith<UnknownPortalMethod> {
            dispatcher.dispatch(PortalMethod.Generated(9999), ByteArray(0), emptyList())
        }

        val canary = dir.resolve("readable-canary")
        Files.writeString(canary, "x")
        assertFailsWith<IllegalStateException> {
            PortalWorkerMain.createWorkerDispatcher(
                rawConfig = null,
                group = null,
                auditCanary = canary,
                maxResponseBytes = 4096,
                onRawHandle = {},
            )
        }
    }

    @Test
    fun `parseWorkerLaunchPlan parses dev-uncontained-socket and seccomp-only and enforces strict mutual exclusion`() {
        val devDecision =
            PortalWorkerMain.parseWorkerLaunchPlan(
                arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/tmp/mzw/p.sock"),
            )
        val devPlan = kotlin.test.assertIs<PortalWorkerMain.WorkerLaunchDecision.Ready>(devDecision).plan
        assertEquals(Path.of("/tmp/mzw/p.sock"), devPlan.devUncontainedSocket)
        assertEquals(false, devPlan.seccompOnly)
        assertEquals(PortalWorkerMain.PreExecMode.Disabled, devPlan.preExec)

        val seccompDecision =
            PortalWorkerMain.parseWorkerLaunchPlan(
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.SECCOMP_ONLY),
            )
        val seccompPlan = kotlin.test.assertIs<PortalWorkerMain.WorkerLaunchDecision.Ready>(seccompDecision).plan
        assertEquals(true, seccompPlan.seccompOnly)
        assertNull(seccompPlan.devUncontainedSocket)
        assertEquals(PortalWorkerMain.PreExecMode.Disabled, seccompPlan.preExec)

        val invalidCombos =
            listOf(
                arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/tmp/p.sock", PortalWorkerArgs.PRE_EXEC_LANDLOCK),
                arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/tmp/p.sock", "--inherited-fd", "3"),
                arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/tmp/p.sock", PortalWorkerArgs.ISOLATED_LAUNCH_ID, SAMPLE_UUID.toString()),
                arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/tmp/p.sock", PortalWorkerArgs.SECCOMP_ONLY),
                arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/tmp/p.sock", "--require-cgroup"),
                arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/tmp/p.sock", PortalWorkerArgs.AUDIT_CANARY, "/tmp/a"),
                arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/tmp/p.sock", PortalWorkerArgs.LOG_SECCOMP_DENIALS),
                arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/tmp/p.sock", PortalWorkerArgs.WORKER_MAX_OPEN_FILES, "64"),
                arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/tmp/p.sock", PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/tmp/p2.sock"),
                arrayOf("/tmp/p.sock", PortalWorkerArgs.SECCOMP_ONLY, PortalWorkerArgs.PRE_EXEC_LANDLOCK),
                arrayOf("/tmp/p.sock", PortalWorkerArgs.SECCOMP_ONLY, PortalWorkerArgs.ISOLATED_LAUNCH_ID, SAMPLE_UUID.toString()),
                arrayOf("/tmp/p.sock", PortalWorkerArgs.SECCOMP_ONLY, PortalWorkerArgs.AUDIT_CANARY, "/tmp/a"),
                arrayOf("/tmp/p.sock", PortalWorkerArgs.SECCOMP_ONLY, PortalWorkerArgs.SECCOMP_ONLY),
            )
        for (invalid in invalidCombos) {
            assertFailsWith<IllegalArgumentException>("Expected rejection for ${invalid.toList()}") {
                PortalWorkerMain.parseWorkerLaunchPlan(invalid)
            }
        }
    }

    private companion object {
        val SAMPLE_UUID: UUID = UUID.fromString("123e4567-e89b-12d3-a456-426614174000")

        @JvmStatic
        fun validPreExecCases(): Stream<Arguments> =
            Stream.of(
                Arguments.of("socket-only", arrayOf("/sock"), PortalWorkerMain.PreExecMode.Disabled),
                Arguments.of("other-flag", arrayOf("/sock", "--worker-group", "g"), PortalWorkerMain.PreExecMode.Disabled),
                Arguments.of(
                    "enabled-no-canary",
                    arrayOf("/sock", PortalWorkerArgs.PRE_EXEC_LANDLOCK),
                    PortalWorkerMain.PreExecMode.Enabled(null),
                ),
                Arguments.of(
                    "enabled-with-canary",
                    arrayOf("/sock", PortalWorkerArgs.PRE_EXEC_LANDLOCK, PortalWorkerArgs.LANDLOCK_CANARY, "/tmp/canary"),
                    PortalWorkerMain.PreExecMode.Enabled(Path.of("/tmp/canary")),
                ),
                Arguments.of(
                    "pre-exec-with-isolated-launch",
                    arrayOf("/sock", PortalWorkerArgs.PRE_EXEC_LANDLOCK, PortalWorkerArgs.ISOLATED_LAUNCH_ID, SAMPLE_UUID.toString()),
                    PortalWorkerMain.PreExecMode.Enabled(null),
                ),
            )

        @JvmStatic
        fun invalidPreExecCases(): Stream<Arguments> =
            Stream.of(
                Arguments.of("canary-without-pre-exec", arrayOf("/sock", PortalWorkerArgs.LANDLOCK_CANARY, "/tmp/c")),
                Arguments.of("canary-missing-value", arrayOf("/sock", PortalWorkerArgs.PRE_EXEC_LANDLOCK, PortalWorkerArgs.LANDLOCK_CANARY)),
                Arguments.of(
                    "canary-flag-like-value",
                    arrayOf("/sock", PortalWorkerArgs.PRE_EXEC_LANDLOCK, PortalWorkerArgs.LANDLOCK_CANARY, "--other"),
                ),
                Arguments.of(
                    "duplicate-pre-exec",
                    arrayOf("/sock", PortalWorkerArgs.PRE_EXEC_LANDLOCK, PortalWorkerArgs.PRE_EXEC_LANDLOCK),
                ),
            )

        @JvmStatic
        fun validIsolatedLaunchIds(): Stream<Arguments> =
            Stream.of(
                Arguments.of("absent", arrayOf("/sock"), null),
                Arguments.of("valid-uuid", arrayOf("/sock", PortalWorkerArgs.ISOLATED_LAUNCH_ID, SAMPLE_UUID.toString()), SAMPLE_UUID),
            )

        @JvmStatic
        fun invalidIsolatedLaunchIds(): Stream<Arguments> =
            Stream.of(
                Arguments.of("missing-value", arrayOf("/sock", PortalWorkerArgs.ISOLATED_LAUNCH_ID)),
                Arguments.of("malformed-uuid", arrayOf("/sock", PortalWorkerArgs.ISOLATED_LAUNCH_ID, "not-a-uuid")),
                Arguments.of(
                    "duplicate",
                    arrayOf(
                        "/sock",
                        PortalWorkerArgs.ISOLATED_LAUNCH_ID,
                        SAMPLE_UUID.toString(),
                        PortalWorkerArgs.ISOLATED_LAUNCH_ID,
                        SAMPLE_UUID.toString(),
                    ),
                ),
            )

        @JvmStatic
        fun validAuditCanaryCases(): Stream<Arguments> =
            Stream.of(
                Arguments.of("absent", arrayOf("/sock"), null),
                Arguments.of("valid-path", arrayOf("/sock", PortalWorkerArgs.AUDIT_CANARY, "/tmp/audit"), Path.of("/tmp/audit")),
            )

        @JvmStatic
        fun invalidAuditCanaryCases(): Stream<Arguments> =
            Stream.of(
                Arguments.of("missing-value", arrayOf("/sock", PortalWorkerArgs.AUDIT_CANARY)),
                Arguments.of("flag-like-value", arrayOf("/sock", PortalWorkerArgs.AUDIT_CANARY, "--foo")),
                Arguments.of("duplicate", arrayOf("/sock", PortalWorkerArgs.AUDIT_CANARY, "/a", PortalWorkerArgs.AUDIT_CANARY, "/b")),
            )

        @JvmStatic
        fun validIdleTimeouts(): Stream<Arguments> =
            Stream.of(
                Arguments.of("null-default", null, 30_000L),
                Arguments.of("non-numeric-default", "not-a-number", 30_000L),
                Arguments.of("positive", "1500", 1_500L),
            )

        @JvmStatic
        fun invalidIdleTimeouts(): Stream<String> = Stream.of("0", "-1", "-500")
    }
}
