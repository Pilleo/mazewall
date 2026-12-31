package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.seccomp.SupervisedKind
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import org.junit.jupiter.params.provider.MethodSource
import org.junit.jupiter.params.provider.ValueSource
import java.nio.file.Path
import java.util.stream.Stream

internal class SupervisorNotificationRouterTest {
    private val arch = Arch.AMD64

    companion object {
        @JvmStatic
        fun jvmVerdictTestCases(): Stream<Pair<JvmVerdict, Int>> =
            Stream.of(
            Pair(JvmVerdict.Deny(NativeConstants.EPERM), NativeConstants.EPERM),
            Pair(JvmVerdict.Deny(NativeConstants.EACCES), NativeConstants.EACCES),
            Pair(JvmVerdict.Allow, 0),
            Pair(JvmVerdict.InjectFd, 0),
        )
    }

    @Test
    fun `custom supervised nr is denied before asking the JVM`() {
        val route = SupervisorNotificationRouter.evaluateFastPath(
            SupervisorNotificationRouter.classify(
                dev.mazewall.platform.lifecycle
                .SyscallNumber(999_999),
                    arch,
            ),
            resolvedPath = null,
            rawPath = null,
        )
        assertEquals(NativeConstants.EPERM, (route as SupervisorRoute.Abort).errno)
    }

    @Test
    fun `open of a bypass path injects the snapshot without resuming tracee pointers`() {
        val javaHome = Path.of(System.getProperty("java.home")).resolve("release")
        val route = SupervisorNotificationRouter.evaluateFastPath(
            SupervisedKind.Open,
            resolvedPath = javaHome,
            rawPath = javaHome.toString(),
            openFlags = NativeConstants.O_RDONLY.toLong(),
            arch = arch,
        )
        assertEquals(SupervisorRoute.InjectFd, route)
    }

    @Test
    fun `open of a bypass path with mutating or unknown flags never fast-paths to InjectFd`() {
        val javaHome = Path.of(System.getProperty("java.home")).resolve("release")
        val amd64 = NativeConstants.openFlagsFor(Arch.AMD64)
        val aarch64 = NativeConstants.openFlagsFor(Arch.AARCH64)
        val mutatingCases = listOf(
            Arch.AMD64 to NativeConstants.O_WRONLY.toLong(),
            Arch.AMD64 to NativeConstants.O_RDWR.toLong(),
            Arch.AMD64 to NativeConstants.O_CREAT.toLong(),
            Arch.AMD64 to NativeConstants.O_TRUNC.toLong(),
            Arch.AMD64 to NativeConstants.O_APPEND.toLong(),
            Arch.AMD64 to amd64.tmpfile.toLong(),
            Arch.AARCH64 to aarch64.tmpfile.toLong(),
            Arch.AMD64 to (1L shl 32),
            Arch.AMD64 to null,
        )
        for ((targetArch, flags) in mutatingCases) {
            val route = SupervisorNotificationRouter.evaluateFastPath(
                SupervisedKind.Open,
                resolvedPath = javaHome,
                rawPath = javaHome.toString(),
                openFlags = flags,
                arch = targetArch,
            )
            assertEquals(SupervisorRoute.AskJvm, route, "Expected AskJvm for arch=${targetArch.name}, flags=$flags")
        }
    }

    @ParameterizedTest
    @ValueSource(strings = ["Foo.class", "../../secret.jar", "/tmp/attacker/META-INF/secret", "<YAMA_ERROR>.class", "/etc/shadow"])
    fun `unresolved open path cannot acquire authority from a classloading suffix`(path: String) {
        val route = SupervisorNotificationRouter.evaluateFastPath(
            SupervisedKind.Open,
            resolvedPath = null,
            rawPath = path,
        )
        assertEquals(NativeConstants.EPERM, (route as SupervisorRoute.Abort).errno)
    }

    @ParameterizedTest(name = "kind={0} verdict={1} -> {2}")
    @CsvSource(
        "Open,    Deny,     Abort",
        "Open,    Allow,    InjectFd",
        "Open,    InjectFd, InjectFd",
        "Accept,  Deny,     Abort",
        "Accept,  Allow,    Continue",
        "Accept,  InjectFd, Continue",
        "Connect, Deny,     Abort",
        "Connect, Allow,    InjectFd",
        "Connect, InjectFd, InjectFd",
        "Exec,    Deny,     Abort",
        "Exec,    Allow,    Unsupported",
        "Exec,    InjectFd, Unsupported",
        "Spawn,   Deny,     Abort",
        "Spawn,   Allow,    Continue",
        "Spawn,   InjectFd, Unsupported",
        "Unknown, Deny,     Abort",
        "Unknown, Allow,    Unsupported",
        "Unknown, InjectFd, Unsupported",
    )
    fun `test evaluateJvm routing table`(
        kindName: String,
        verdictType: String,
        expectedRouteType: String,
    ) {
        val kind = when (kindName) {
            "Open" -> SupervisedKind.Open
            "Accept" -> SupervisedKind.Accept
            "Connect" -> SupervisedKind.Connect
            "Exec" -> SupervisedKind.Exec
            "Spawn" -> SupervisedKind.Spawn
            else -> SupervisedKind.Unknown
        }
        val verdict = when (verdictType) {
            "Allow" -> JvmVerdict.Allow
            "InjectFd" -> JvmVerdict.InjectFd
            else -> JvmVerdict.Deny(NativeConstants.EPERM)
        }
        val route = SupervisorNotificationRouter.evaluateJvm(kind, verdict)
        if (expectedRouteType == "Unsupported") {
            assertEquals(NativeConstants.EPERM, (route as SupervisorRoute.Abort).errno)
            return
        }
        val expectedRoute = when (expectedRouteType) {
            "Continue" -> SupervisorRoute.Continue
            "InjectFd" -> SupervisorRoute.InjectFd
            "Abort" -> SupervisorRoute.Abort(NativeConstants.EPERM, "jvm deny")
            else -> error("Unknown expected route $expectedRouteType")
        }
        assertEquals(expectedRoute, route)
    }

    @Test
    fun `unknown jvm decision code is deny EPERM`() {
        assertEquals(JvmVerdict.Deny(NativeConstants.EPERM), SupervisorNotificationRouter.parseJvmVerdict(99, 0))
    }

    @Test
    fun `unknown jvm decision is represented before fail closed conversion`() {
        assertEquals(JvmVerdictParse.Unknown(99), SupervisorNotificationRouter.decodeJvmVerdict(99, 0))
    }

    @ParameterizedTest(name = "{0} round-trips wire format")
    @MethodSource("jvmVerdictTestCases")
    fun `jvm verdict wire codes round-trip`(testCase: Pair<JvmVerdict, Int>) {
        val (verdict, errno) = testCase
        assertEquals(verdict, SupervisorNotificationRouter.parseJvmVerdict(verdict.toWire(), errno))
    }

    @ParameterizedTest(name = "kind {0} maps to inject target {1}")
    @CsvSource(
        "Open, Open",
        "Accept, Accept",
        "Connect, Connect",
        "Unknown, Unsupported",
        "Exec, Unsupported",
        "Spawn, Unsupported",
    )
    fun `inject target follows kind not raw nr`(
        kindName: String,
        expectedTargetName: String,
    ) {
        val kind = when (kindName) {
            "Open" -> SupervisedKind.Open
            "Accept" -> SupervisedKind.Accept
            "Connect" -> SupervisedKind.Connect
            "Exec" -> SupervisedKind.Exec
            "Spawn" -> SupervisedKind.Spawn
            else -> SupervisedKind.Unknown
        }
        val target = injectTarget(kind)
        val actualTargetName = when (target) {
            is InjectTarget.Open -> "Open"
            is InjectTarget.Accept -> "Accept"
            is InjectTarget.Connect -> "Connect"
            is InjectTarget.Unsupported -> "Unsupported"
        }
        assertEquals(expectedTargetName, actualTargetName)
    }

    @Test
    fun `live stack architecture gate fails closed on aarch64`() {
        org.junit.jupiter.api.assertThrows<UnsupportedOperationException> {
            dev.mazewall.ffi.enforcer.internal
                .requireSupportedLiveArchitecture(Arch.AARCH64)
        }
        dev.mazewall.ffi.enforcer.internal
            .requireSupportedLiveArchitecture(Arch.AMD64)
    }

    @Test
    fun `LiveObservationProtocol parseLiveOpen uses architecture-specific syscall numbers and O_LARGEFILE`() {
        val amd64Flags = NativeConstants.openFlagsFor(Arch.AMD64)
        val aarch64Flags = NativeConstants.openFlagsFor(Arch.AARCH64)
        val amd64Parsed = LiveObservationProtocol.parseLiveOpen(
            Arch.AUDIT_ARCH_X86_64,
            Syscall.OPENAT.numberFor(Arch.AMD64),
            longArrayOf(
                NativeConstants.AT_FDCWD.toLong(),
                0x1000L,
                (NativeConstants.O_CLOEXEC or amd64Flags.largefile or amd64Flags.nofollow).toLong(),
                0L,
                0L,
                0L,
            ),
        )
        assertEquals(Syscall.OPENAT, amd64Parsed?.syscall)
        val aarch64Parsed = LiveObservationProtocol.parseLiveOpen(
            Arch.AUDIT_ARCH_AARCH64,
            Syscall.OPENAT.numberFor(Arch.AARCH64),
            longArrayOf(
                NativeConstants.AT_FDCWD.toLong(),
                0x1000L,
                (NativeConstants.O_CLOEXEC or aarch64Flags.largefile or aarch64Flags.nofollow).toLong(),
                0L,
                0L,
                0L,
            ),
        )
        assertEquals(Syscall.OPENAT, aarch64Parsed?.syscall)
        // AMD64 openat number (257) is not openat on aarch64 (56).
        assertEquals(
            null,
            LiveObservationProtocol.parseLiveOpen(
                Arch.AUDIT_ARCH_AARCH64,
                Syscall.OPENAT.numberFor(Arch.AMD64),
                longArrayOf(NativeConstants.AT_FDCWD.toLong(), 0x1000L, NativeConstants.O_CLOEXEC.toLong(), 0L, 0L, 0L),
            ),
        )
        // Valid regular-file write flags parse so ApplicationWrite corridors can evaluate them,
        // while READ corridors still reject them via isAllowedOpenFlagsAnySupportedArch.
        for (writeFlag in listOf(
            NativeConstants.O_WRONLY,
            NativeConstants.O_RDWR,
            NativeConstants.O_WRONLY or NativeConstants.O_CREAT,
            NativeConstants.O_WRONLY or NativeConstants.O_TRUNC,
            NativeConstants.O_WRONLY or NativeConstants.O_APPEND,
        )) {
            val expectedFlags = NativeConstants.O_CLOEXEC or amd64Flags.nofollow or writeFlag
            val expectedMode = if ((writeFlag and NativeConstants.O_CREAT) != 0) 0b110_100_000 else 0
            assertEquals(
                ParsedLiveOpen(Syscall.OPENAT, 0x1000L, expectedFlags, expectedMode),
                LiveObservationProtocol.parseLiveOpen(
                    Arch.AUDIT_ARCH_X86_64,
                    Syscall.OPENAT.numberFor(Arch.AMD64),
                    longArrayOf(
                        NativeConstants.AT_FDCWD.toLong(),
                        0x1000L,
                        expectedFlags.toLong(),
                        expectedMode.toLong(),
                        0L,
                        0L,
                    ),
                ),
            )
            assertEquals(false, LiveObservationProtocol.isAllowedOpenFlagsAnySupportedArch(expectedFlags))
        }
        // Directory and invalid create-mode bits remain rejected.
        assertEquals(
            null,
            LiveObservationProtocol.parseLiveOpen(
                Arch.AUDIT_ARCH_X86_64,
                Syscall.OPENAT.numberFor(Arch.AMD64),
                longArrayOf(
                    NativeConstants.AT_FDCWD.toLong(),
                    0x1000L,
                    (NativeConstants.O_CLOEXEC or amd64Flags.nofollow or amd64Flags.directory).toLong(),
                    0L,
                    0L,
                    0L,
                ),
            ),
        )
        assertEquals(
            null,
            LiveObservationProtocol.parseLiveOpen(
                Arch.AUDIT_ARCH_X86_64,
                Syscall.OPENAT.numberFor(Arch.AMD64),
                longArrayOf(
                    NativeConstants.AT_FDCWD.toLong(),
                    0x1000L,
                    (NativeConstants.O_CLOEXEC or amd64Flags.nofollow or NativeConstants.O_WRONLY or NativeConstants.O_CREAT).toLong(),
                    0b1_000_000_000L,
                    0L,
                    0L,
                ),
            ),
        )
    }
}
