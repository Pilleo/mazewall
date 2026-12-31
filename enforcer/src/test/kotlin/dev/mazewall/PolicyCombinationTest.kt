package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.SandboxedPath
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.io.File
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PolicyCombinationTest {
    @Test
    fun `plus operator works and resolves types correctly`() {
        val p1 = ProcessPolicyBuilder.denyList().blockProcessCreation().build()
        val p2 = ProcessPolicyBuilder
            .denyList()
            .allowNonThreadClone()
            .blockNetwork()
            .build()
        val p3 = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead(SandboxedPath.of("/t1", true))
            .build()

        // P + P -> P
        val combinedPP: Policy<PolicyScope.ProcessWideSafe, Uncompiled> = p1 + p2
        assertFalse(combinedPP.isSyscallAllowed(Syscall.EXECVE))
        assertFalse(combinedPP.isSyscallAllowed(Syscall.CONNECT))
        assertFalse(combinedPP.enforceLandlock)

        // P + T -> T
        val combinedPT: Policy<PolicyScope.ThreadLocalOnly, Uncompiled> = p1 + p3
        assertTrue(combinedPT.enforceLandlock)

        // T + P -> T
        val combinedTP: Policy<PolicyScope.ThreadLocalOnly, Uncompiled> = p3 + p1
        assertTrue(combinedTP.enforceLandlock)
    }

    @ParameterizedTest(name = "io_uring_setup allowed={3} ({0})")
    @MethodSource("ioUringCases")
    fun `io_uring_setup restriction tracks open or openat denial and Landlock activity`(
        label: String,
        policy: Policy<*, Uncompiled>,
        expectedLandlock: Boolean,
        expectedIoUringAllowed: Boolean,
    ) {
        assertEquals(expectedLandlock, policy.enforceLandlock, label)
        assertEquals(expectedIoUringAllowed, policy.isSyscallAllowed(Syscall.IO_URING_SETUP), label)
    }

    @Test
    fun `io_uring_setup blocking is resolved correctly during policy combination`() {
        val p1 = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .block(Syscall.OPEN)
            .allow(Syscall.IO_URING_SETUP)
            .build()
        val p2 = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allow(Syscall.OPEN)
            .allow(Syscall.IO_URING_SETUP)
            .build()

        val combined = Policy.combine(p1, p2)
        assertFalse(combined.isSyscallAllowed(Syscall.IO_URING_SETUP), "combined policy should block io_uring_setup because open is restricted overall and Landlock is not active")
    }

    @ParameterizedTest(name = "hasSupervisedSyscalls for default action {0} is {1}")
    @MethodSource("supervisedDefaultActionCases")
    fun `hasSupervisedSyscalls reflects whether defaultAction is ACT_NOTIFY`(
        action: SeccompAction,
        expectedSupervised: Boolean,
    ) {
        val policy = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .defaultAction(action)
            .build()
        assertEquals(expectedSupervised, policy.definition.hasSupervisedSyscalls)
    }

    @Test
    fun `hasSupervisedSyscalls is true for explicit ACT_NOTIFY syscall`() {
        val policy = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .addAction(SeccompAction.ACT_NOTIFY, Syscall.GETPPID)
            .build()
        assertTrue(policy.definition.hasSupervisedSyscalls)
    }

    @ParameterizedTest(name = "Policy combine is commutative for ({0}, {1}) -> {2}")
    @MethodSource("actionLatticePairs")
    fun `combine is commutative across ordered SeccompAction restrictiveness pairs`(
        weaker: SeccompAction,
        stronger: SeccompAction,
        expected: SeccompAction,
    ) {
        val pWeaker =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(weaker)
                .addAction(weaker, Syscall.GETPPID)
                .build()
        val pStronger =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(stronger)
                .addAction(stronger, Syscall.GETPPID)
                .build()

        val left = Policy.combine(pWeaker, pStronger)
        val right = Policy.combine(pStronger, pWeaker)
        assertEquals(expected, left.defaultAction)
        assertEquals(expected, right.defaultAction)
        assertEquals(expected, left.syscallActions[Syscall.GETPPID])
        assertEquals(expected, right.syscallActions[Syscall.GETPPID])
    }

    @Test
    fun `enforceLandlock is true when Landlock paths are specified`() {
        val policy = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead("/tmp")
            .build()
        assertTrue(policy.enforceLandlock, "enforceLandlock should be true when Landlock paths are specified")
    }

    @Test
    fun `enforceLandlock is false when no Landlock paths are specified`() {
        val emptyPolicy = ProcessPolicyBuilder.denyList().denyExecutableMappings().build()
        assertFalse(emptyPolicy.enforceLandlock, "enforceLandlock should be false when no Landlock paths are specified")
    }

    @Test
    fun `combine prefers block companion ERRNO over TRACE regardless of order`() {
        val deny =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .block(Syscall.OPEN)
                .build()
        val trace =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .addAction(SeccompAction.ACT_TRACE(1), Syscall.OPEN)
                .build()

        assertEquals(SeccompAction.ACT_ERRNO(), deny.syscallActions[Syscall.OPEN])
        assertEquals(SeccompAction.ACT_ERRNO(), Policy.combine(deny, trace).syscallActions[Syscall.OPEN])
        assertEquals(SeccompAction.ACT_ERRNO(), Policy.combine(trace, deny).syscallActions[Syscall.OPEN])
        assertEquals(SeccompAction.ACT_ERRNO(), Policy.restrictFurtherWith(trace, deny).syscallActions[Syscall.OPEN])

        val openNr = Syscall.OPEN.numberFor(Arch.current())
        assertEquals(
            SeccompAction.ACT_ERRNO(),
            Policy.combine(trace, deny).syscallActionNumbers(Arch.current())[openNr],
        )
    }

    @Test
    fun `combine prefers ACT_ERRNO instance over TRACE for defaults`() {
        val errnoDefault =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_ERRNO(dev.mazewall.ffi.NativeConstants.EACCES))
                .build()
        val traceDefault =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_TRACE(1))
                .build()

        assertEquals(
            SeccompAction.ACT_ERRNO(dev.mazewall.ffi.NativeConstants.EACCES),
            Policy.combine(errnoDefault, traceDefault).defaultAction,
        )
        assertEquals(
            SeccompAction.ACT_ERRNO(dev.mazewall.ffi.NativeConstants.EACCES),
            Policy.combine(traceDefault, errnoDefault).defaultAction,
        )
    }

    @Test
    fun `worker filesystem mutation does not alias an already built policy`(
        @TempDir tempDir: java.nio.file.Path,
    ) {
        // Process builders cannot acquire filesystem state; packaged compile fixtures enforce
        // that boundary. Worker mutation must preserve previously frozen definitions.
        val rPath = tempDir.resolve("read").toString()
        val base = WorkerPolicyBuilder.denyList().denyExecutableMappings()
        val untouched = base.build()

        base.allowFsRead(rPath)
        assertTrue(base.build().allowedFsReadPaths.isNotEmpty(), "Ignored worker mutator result must retain the grant")
        assertFalse(untouched.definition.allowedFsReadPaths.isNotEmpty(), "Already built policy must not gain FS paths")
        assertTrue(untouched.definition.allowedFsWritePaths.isEmpty())
    }

    @Test
    fun `fixed worker builder carries fs state and stays thread-local typed`(
        @TempDir tempDir: java.nio.file.Path,
    ) {
        val rPath = tempDir.resolve("r").toString()
        val wPath = tempDir.resolve("w").toString()

        val promoted: Policy<PolicyScope.ThreadLocalOnly, Uncompiled> =
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_ALLOW)
                .allowFsRead(rPath)
                .allowFsWrite(wPath)
                .build()

        assertTrue(promoted.definition.allowedFsReadPaths.any { it.value == SandboxedPath.of(rPath, true).value })
        assertTrue(promoted.definition.allowedFsWritePaths.any { it.value == SandboxedPath.of(wPath, true).value })
    }

    @Test
    fun `combine and intersection prefer ACT_NOTIFY over ACT_TRACE across explicit and default actions`() {
        val notifyExplicit =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .addAction(SeccompAction.ACT_NOTIFY, Syscall.GETPPID)
                .build()
        val traceExplicit =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .addAction(SeccompAction.ACT_TRACE(7), Syscall.GETPPID)
                .build()

        for (combined in listOf(
            Policy.combine(notifyExplicit, traceExplicit).definition,
            Policy.combine(traceExplicit, notifyExplicit).definition,
            Policy.restrictFurtherWith(notifyExplicit, traceExplicit).definition,
            Policy.restrictFurtherWith(traceExplicit, notifyExplicit).definition,
            PolicyDefinition.combine(notifyExplicit.definition, traceExplicit.definition),
            PolicyDefinition.combine(traceExplicit.definition, notifyExplicit.definition),
            PolicyDefinition.intersection(notifyExplicit.definition, traceExplicit.definition),
            PolicyDefinition.intersection(traceExplicit.definition, notifyExplicit.definition),
        )) {
            assertEquals(SeccompAction.ACT_NOTIFY, combined.syscallActions[Syscall.GETPPID])
            for (arch in listOf(Arch.AMD64, Arch.AARCH64)) {
                assertEquals(
                    SeccompAction.ACT_NOTIFY,
                    combined.syscallActionNumbers(arch)[Syscall.GETPPID.numberFor(arch)],
                    "Expected ACT_NOTIFY on ${arch.name}",
                )
            }
        }

        val notifyDefault =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_NOTIFY)
                .build()
        val traceDefault =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_TRACE(7))
                .build()

        assertEquals(SeccompAction.ACT_NOTIFY, Policy.combine(notifyDefault, traceDefault).defaultAction)
        assertEquals(SeccompAction.ACT_NOTIFY, Policy.combine(traceDefault, notifyDefault).defaultAction)

        // Explicit-versus-default intersections preserve ACT_NOTIFY over ACT_TRACE in both orders.
        for (combined in listOf(
            Policy.combine(traceDefault, notifyExplicit).definition,
            Policy.combine(notifyExplicit, traceDefault).definition,
            Policy.combine(notifyDefault, traceExplicit).definition,
            Policy.combine(traceExplicit, notifyDefault).definition,
        )) {
            assertEquals(SeccompAction.ACT_NOTIFY, combined.syscallActions[Syscall.GETPPID])
        }
        assertEquals(SeccompAction.ACT_TRACE(7), Policy.combine(traceDefault, notifyExplicit).defaultAction)
        assertEquals(SeccompAction.ACT_NOTIFY, Policy.combine(notifyDefault, traceExplicit).defaultAction)

        // Adjacent action controls remain unchanged.
        val errnoExplicit =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .addAction(SeccompAction.ACT_ERRNO(dev.mazewall.ffi.NativeConstants.EACCES), Syscall.GETPPID)
                .build()
        val logExplicit =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .addAction(SeccompAction.ACT_LOG, Syscall.GETPPID)
                .build()
        assertEquals(
            SeccompAction.ACT_ERRNO(dev.mazewall.ffi.NativeConstants.EACCES),
            Policy.combine(errnoExplicit, notifyExplicit).syscallActions[Syscall.GETPPID],
        )
        assertEquals(
            SeccompAction.ACT_ERRNO(dev.mazewall.ffi.NativeConstants.EACCES),
            Policy.combine(notifyExplicit, errnoExplicit).syscallActions[Syscall.GETPPID],
        )
        assertEquals(SeccompAction.ACT_TRACE(7), Policy.combine(traceExplicit, logExplicit).syscallActions[Syscall.GETPPID])
        assertEquals(SeccompAction.ACT_TRACE(7), Policy.combine(logExplicit, traceExplicit).syscallActions[Syscall.GETPPID])
    }

    @Test
    fun `TcpPortPolicy validates bounds and intersects monotonically without failing open`() {
        assertFailsWith<IllegalArgumentException> { TcpPortPolicy.allow(-1) }
        assertFailsWith<IllegalArgumentException> { TcpPortPolicy.allow(65_536) }

        val zeroAndMax = TcpPortPolicy.allow(0, 65_535)
        assertEquals(TcpPortPolicy.AllowPorts(setOf(0, 65_535)), zeroAndMax)
        assertEquals(zeroAndMax.hashCode(), TcpPortPolicy.AllowPorts(setOf(65_535, 0)).hashCode())
        assertTrue(zeroAndMax.toString().contains("65535"))

        val web = WorkerPolicyBuilder.denyList().allowTcpConnectPorts(443, 80).build()
        val api = WorkerPolicyBuilder.denyList().allowTcpConnectPorts(443, 8443).build()
        val alt = WorkerPolicyBuilder.denyList().allowTcpConnectPorts(8080).build()
        val unrestrained = WorkerPolicyBuilder.denyList().build()

        val met = Policy.combine(web, api)
        assertEquals(TcpPortPolicy.allow(443), met.tcpConnectPolicy)
        assertEquals(TcpPortPolicy.allow(80, 443), Policy.combine(web, unrestrained).tcpConnectPolicy)
        assertEquals(TcpPortPolicy.DENY_ALL, Policy.combine(web, alt).tcpConnectPolicy)

        val chained = WorkerPolicyBuilder
            .denyList()
            .allowTcpConnectPorts(80)
            .allowTcpConnectPorts(443)
            .build()
        assertEquals(TcpPortPolicy.allow(80, 443), chained.tcpConnectPolicy)

        val bound = WorkerPolicyBuilder.denyList().allowTcpBindPorts(0, 8080).build()
        assertEquals(TcpPortPolicy.allow(0, 8080), bound.tcpBindPolicy)
    }

    @Test
    fun `TCP-only and execute path policies decouple FS Landlock from Net Landlock and preserve scope bounds`() {
        val tcpOnly =
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .base(
                    ProcessPolicyBuilder
                    .denyList()
                    .blockNetwork()
                    .blockProcessCreation()
                    .block(Syscall.OPENAT)
                    .build(),
                ).allowTcpConnectPorts(443)
                .build()
        assertFalse(tcpOnly.definition.enforceFilesystemLandlock)
        assertTrue(tcpOnly.definition.enforceLandlock)
        assertFalse(tcpOnly.isSyscallAllowed(Syscall.OPENAT))

        val fsOnly = WorkerPolicyBuilder.denyList().allowFsRead("/etc").build()
        val combined = Policy.combine(fsOnly, tcpOnly)
        assertTrue(combined.definition.enforceFilesystemLandlock)
        assertEquals(setOf("/etc"), combined.allowedFsReadPaths.map { it.value }.toSet())
        assertEquals(TcpPortPolicy.allow(443), combined.tcpConnectPolicy)

        val execPolicy = WorkerPolicyBuilder.denyList().allowFsExecute("/usr/bin/env").build()
        assertTrue(execPolicy.definition.enforceFilesystemLandlock)
        assertEquals(setOf("/usr/bin/env"), execPolicy.allowedFsExecutePaths.map { it.value }.toSet())

        val fsResources = FileSystemPolicy.AllowResources(setOf(SandboxedPath.of("/r", true)), setOf(SandboxedPath.of("/w", true)), setOf(SandboxedPath.of("/x", true)))
        val withResources = WorkerPolicyBuilder.denyList().filesystem(fsResources).build()
        assertEquals(setOf("/x"), withResources.allowedFsExecutePaths.map { it.value }.toSet())

        val forgedExec =
            PolicyDefinition<PolicyScope.ProcessWideSafe>().copyExtended(
                allowedFsExecutePaths = setOf(SandboxedPath.of("/bin/sh", true)),
                enforceFilesystemLandlock = true,
            )
        val forgedTcp = PolicyDefinition<PolicyScope.ProcessWideSafe>().copyExtended(tcpConnectPolicy = TcpPortPolicy.allow(443))
        val forgedBind = PolicyDefinition<PolicyScope.ProcessWideSafe>().copyExtended(tcpBindPolicy = TcpPortPolicy.DENY_ALL)
        for (forged in listOf(forgedExec, forgedTcp, forgedBind)) {
            assertFailsWith<IllegalArgumentException> {
                ProcessPolicyBuilder.denyList().base(forged)
            }
        }
    }

    @Test
    fun `PolicyDefinition equality hashing destructuring copy and process claims work cleanly`() {
        val phrase = "denied"
        val regex = Regex("foo")
        val base =
            WorkerPolicyBuilder
                .denyList()
                .allowFsRead("/r")
                .allowFsWrite("/w")
                .allowFsExecute("/x")
                .allowTcpConnectPorts(443)
                .allowTcpBindPorts(8080)
                .customViolationPhrase(phrase)
                .customViolationRegex(regex)
                .build()
        val def = base.definition
        val (d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11) = def
        assertEquals(def.defaultAction, d1)
        assertEquals(def.syscallActions, d2)
        assertEquals(def.allowMmapExec, d3)
        assertEquals(def.allowNonThreadClone, d4)
        assertEquals(def.allowUnsafePrctl, d5)
        assertEquals(def.lockIntelCet, d6)
        assertEquals(def.allowedFsReadPaths, d7)
        assertEquals(def.allowedFsWritePaths, d8)
        assertEquals(def.enforceFilesystemLandlock, d9)
        assertEquals(def.customViolationPhrases, d10)
        assertEquals(def.customViolationRegexes, d11)

        val copiedExtended = def.copyExtended()
        assertEquals(def, copiedExtended)
        assertEquals(def.hashCode(), copiedExtended.hashCode())
        assertTrue(def.toString().contains("tcpConnectPolicy"))
        assertFalse(def.equals("not-a-policy"))

        val variants =
            listOf(
                def.copy(defaultAction = SeccompAction.ACT_ERRNO()),
                def.copy(syscallActions = mapOf(Syscall.SOCKET to SeccompAction.ACT_ERRNO())),
                def.copy(allowMmapExec = !def.allowMmapExec),
                def.copy(allowNonThreadClone = !def.allowNonThreadClone),
                def.copy(allowUnsafePrctl = !def.allowUnsafePrctl),
                def.copy(lockIntelCet = !def.lockIntelCet),
                def.copy(allowedFsReadPaths = emptySet()),
                def.copy(allowedFsWritePaths = emptySet()),
                def.copy(enforceLandlock = false),
                def.copy(customViolationPhrases = emptyList()),
                def.copy(customViolationRegexes = emptyList()),
                def.copyExtended(allowedFsExecutePaths = emptySet()),
                def.copyExtended(tcpConnectPolicy = TcpPortPolicy.Unrestricted),
                def.copyExtended(tcpBindPolicy = TcpPortPolicy.Unrestricted),
            )
        variants.forEach { variant -> assertTrue(def != variant) }

        val processDef = ProcessPolicyBuilder.denyList().build().definition
        assertTrue(processDef.copy().isProcessClaimed())
        assertEquals(setOf("/x"), base.allowedFsExecutePaths.map { it.value }.toSet())
        assertEquals(TcpPortPolicy.allow(8080), base.tcpBindPolicy)
    }

    private companion object {
        @JvmStatic
        fun ioUringCases(): Stream<Arguments> =
            Stream.of(
                Arguments.of(
                    "open-blocked-no-landlock",
                    ProcessPolicyBuilder
                        .denyList()
                        .denyExecutableMappings()
                        .block(Syscall.OPEN)
                        .allow(Syscall.IO_URING_SETUP)
                        .build(),
                    false,
                    false,
                ),
                Arguments.of(
                    "openat-blocked-no-landlock",
                    ProcessPolicyBuilder
                        .denyList()
                        .denyExecutableMappings()
                        .block(Syscall.OPENAT)
                        .allow(Syscall.IO_URING_SETUP)
                        .build(),
                    false,
                    false,
                ),
                Arguments.of(
                    "open-and-openat-allowed",
                    ProcessPolicyBuilder
                        .denyList()
                        .denyExecutableMappings()
                        .allow(Syscall.OPEN)
                        .allow(Syscall.OPENAT)
                        .allow(Syscall.IO_URING_SETUP)
                        .build(),
                    false,
                    true,
                ),
                Arguments.of(
                    "open-blocked-with-landlock",
                    WorkerPolicyBuilder
                        .denyList()
                        .denyExecutableMappings()
                        .block(Syscall.OPEN)
                        .allow(Syscall.IO_URING_SETUP)
                        .allowFsRead("/some/path")
                        .build(),
                    true,
                    false,
                ),
            )

        @JvmStatic
        fun supervisedDefaultActionCases(): Stream<Arguments> =
            Stream.of(
                Arguments.of(SeccompAction.ACT_ALLOW, false),
                Arguments.of(SeccompAction.ACT_ERRNO(), false),
                Arguments.of(SeccompAction.ACT_TRACE(1), false),
                Arguments.of(SeccompAction.ACT_KILL_THREAD, false),
                Arguments.of(SeccompAction.ACT_KILL_PROCESS, false),
                Arguments.of(SeccompAction.ACT_NOTIFY, true),
            )

        @JvmStatic
        fun actionLatticePairs(): Stream<Arguments> {
            val ordered =
                listOf(
                    SeccompAction.ACT_ALLOW,
                    SeccompAction.ACT_TRACE(1),
                    SeccompAction.ACT_NOTIFY,
                    SeccompAction.ACT_ERRNO(dev.mazewall.ffi.NativeConstants.EPERM),
                    SeccompAction.ACT_KILL_THREAD,
                    SeccompAction.ACT_KILL_PROCESS,
                )
            return Stream.of(
                *ordered
                    .flatMapIndexed { i, weaker ->
                        ordered.drop(i).map { stronger -> Arguments.of(weaker, stronger, stronger) }
                    }.toTypedArray(),
            )
        }
    }
}
