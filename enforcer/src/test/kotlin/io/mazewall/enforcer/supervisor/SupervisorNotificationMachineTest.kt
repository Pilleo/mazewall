package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.*
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.seccomp.SupervisedKind
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import io.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import org.junit.jupiter.params.provider.MethodSource
import org.junit.jupiter.params.provider.ValueSource
import java.nio.file.Path
import java.util.stream.Stream

internal class SupervisorNotificationMachineTest {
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

        data class ExecRewriteCase(
            val name: String,
            val arch: Arch,
            val path: String?,
            val expectedPlan: ExecRewritePlan,
        ) {
            override fun toString(): String = name
        }

        @JvmStatic
        fun execRewriteCases(): Stream<ExecRewriteCase> =
            Stream.of(
            ExecRewriteCase("unsupported on AARCH64", Arch.AARCH64, "/bin/true", ExecRewritePlan.UnsupportedArch),
            ExecRewriteCase("missing path on AMD64", Arch.AMD64, null, ExecRewritePlan.MissingPath),
            ExecRewriteCase("ready on AMD64 with path", Arch.AMD64, "/bin/true", ExecRewritePlan.Ready("/bin/true")),
        )
    }

    @Test
    fun `custom supervised nr is denied before asking the JVM`() {
        val route = SupervisorNotificationMachine.evaluateFastPath(
            SupervisorNotificationMachine.classify(
                io.mazewall.platform.lifecycle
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
        val route = SupervisorNotificationMachine.evaluateFastPath(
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
            val route = SupervisorNotificationMachine.evaluateFastPath(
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
        val route = SupervisorNotificationMachine.evaluateFastPath(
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
        "Exec,    Allow,    SecureExec",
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
        val route = SupervisorNotificationMachine.evaluateJvm(kind, verdict)
        if (expectedRouteType == "Unsupported") {
            assertEquals(NativeConstants.EPERM, (route as SupervisorRoute.Abort).errno)
            return
        }
        val expectedRoute = when (expectedRouteType) {
            "Continue" -> SupervisorRoute.Continue
            "SecureExec" -> SupervisorRoute.SecureExec
            "InjectFd" -> SupervisorRoute.InjectFd
            "Abort" -> SupervisorRoute.Abort(NativeConstants.EPERM, "jvm deny")
            else -> error("Unknown expected route $expectedRouteType")
        }
        assertEquals(expectedRoute, route)
    }

    @Test
    fun `unknown jvm decision code is deny EPERM`() {
        assertEquals(JvmVerdict.Deny(NativeConstants.EPERM), SupervisorNotificationMachine.parseJvmVerdict(99, 0))
    }

    @Test
    fun `unknown jvm decision is represented before fail closed conversion`() {
        assertEquals(JvmVerdictParse.Unknown(99), SupervisorNotificationMachine.decodeJvmVerdict(99, 0))
    }

    @ParameterizedTest(name = "{0} round-trips wire format")
    @MethodSource("jvmVerdictTestCases")
    fun `jvm verdict wire codes round-trip`(testCase: Pair<JvmVerdict, Int>) {
        val (verdict, errno) = testCase
        assertEquals(verdict, SupervisorNotificationMachine.parseJvmVerdict(verdict.toWire(), errno))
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

    @ParameterizedTest(name = "{0}")
    @MethodSource("execRewriteCases")
    fun `exec rewrite planning tests`(testCase: ExecRewriteCase) {
        assertEquals(testCase.expectedPlan, planExecRewrite(testCase.arch, testCase.path, null))
    }
}
