package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.PolicyArgumentRules
import dev.mazewall.enforcer.api.PolicyBuilder
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.enforcer.engine.FilterInstallationPlanner
import dev.mazewall.enforcer.internal.seccomp.BpfFilter
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

/**
 * Exact symbolic differential oracle over Mazewall's forward-only classic BPF programs.
 *
 * Proves spec equivalence between [PolicyArgumentRules] / policy presets and the actual emitted
 * BPF instructions across [Arch.AMD64] and [Arch.AARCH64], plus non-vacuous delta planning and
 * JVM-floor survival.
 */
class BpfSymbolicDifferentialTest {
    @ParameterizedTest(name = "preset {0} on {1} satisfies spec equivalence and JVM floor")
    @MethodSource("presetCases")
    fun `presets satisfy symbolic spec equivalence and clone-thread survival`(
        name: String,
        policy: PolicyDefinition<*>,
        arch: Arch,
    ) {
        val program = BpfFilter.build(arch, policy, warnOnUnsafePrctl = false).instructions
        val paths = BpfSymbolicVerifier.extractPaths(program)
        val rules = PolicyArgumentRules.of(policy)

        assertTrue(paths.isNotEmpty(), "$name ($arch): BPF program must have at least one return path")
        assertTrue(
            BpfSymbolicVerifier.cloneThreadAlwaysAllowed(program, arch),
            "$name ($arch): clone(CLONE_THREAD) without CLONE_NEW* must always return ACT_ALLOW",
        )

        if (arch[Syscall.CLONE] >= 0) {
            val cloneZero = BpfSymbolicVerifier.verdictForExact(program, arch, arch[Syscall.CLONE], longArrayOf(0L))
            val cloneNewUser = BpfSymbolicVerifier.verdictForExact(program, arch, arch[Syscall.CLONE], longArrayOf(CLONE_NEWUSER))
            if (rules.inspectNonThreadClone) {
                assertNotEquals(
                    NativeConstants.SECCOMP_RET_ALLOW,
                    cloneZero,
                    "$name ($arch): inspectNonThreadClone=true must deny clone(0)",
                )
                assertNotEquals(
                    NativeConstants.SECCOMP_RET_ALLOW,
                    cloneNewUser,
                    "$name ($arch): inspectNonThreadClone=true must deny clone(CLONE_NEWUSER)",
                )
            } else if (policy.effectiveActionFor(Syscall.CLONE) == SeccompAction.ACT_ALLOW) {
                assertEquals(
                    NativeConstants.SECCOMP_RET_ALLOW,
                    cloneZero,
                    "$name ($arch): allowNonThreadClone=true with ACT_ALLOW must permit clone(0)",
                )
            }
        }

        if (arch[Syscall.CLONE3] >= 0) {
            val clone3Verdicts = BpfSymbolicVerifier.possibleVerdictsFor(paths, arch, arch[Syscall.CLONE3])
            assertEquals(
                setOf(NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.ENOSYS),
                clone3Verdicts,
                "$name ($arch): clone3 must unconditionally return ENOSYS",
            )
        }

        if (arch[Syscall.MMAP] >= 0) {
            val mmapExec = BpfSymbolicVerifier.verdictForExact(program, arch, arch[Syscall.MMAP], longArrayOf(0L, 4096L, PROT_EXEC))
            if (!rules.allowExecutableMappings) {
                assertNotEquals(
                    NativeConstants.SECCOMP_RET_ALLOW,
                    mmapExec,
                    "$name ($arch): allowExecutableMappings=false must deny mmap(PROT_EXEC)",
                )
            }
        }

        if (arch[Syscall.PRCTL] >= 0) {
            val prctlSetMm = BpfSymbolicVerifier.verdictForExact(program, arch, arch[Syscall.PRCTL], longArrayOf(PR_SET_MM))
            if (rules.inspectUnsafePrctl) {
                assertNotEquals(
                    NativeConstants.SECCOMP_RET_ALLOW,
                    prctlSetMm,
                    "$name ($arch): inspectUnsafePrctl=true must deny prctl(PR_SET_MM)",
                )
            } else if (policy.effectiveActionFor(Syscall.PRCTL) == SeccompAction.ACT_ALLOW) {
                assertEquals(
                    NativeConstants.SECCOMP_RET_ALLOW,
                    prctlSetMm,
                    "$name ($arch): allowUnsafePrctl=true with ACT_ALLOW must permit prctl(PR_SET_MM)",
                )
            }
        }

        for (criticalNr in listOf(arch[Syscall.FUTEX], arch[Syscall.RT_SIGRETURN], arch[Syscall.EXIT_GROUP])) {
            if (criticalNr >= 0) {
                val verdicts = BpfSymbolicVerifier.possibleVerdictsFor(paths, arch, criticalNr)
                assertEquals(
                    setOf(NativeConstants.SECCOMP_RET_ALLOW),
                    verdicts,
                    "$name ($arch): JVM critical syscall nr=$criticalNr must always be ACT_ALLOW",
                )
            }
        }
    }

    @ParameterizedTest(name = "NO_NETWORK and denyNetwork block all io_uring syscalls on {0}")
    @MethodSource("architectures")
    fun `network-denying presets block all three io_uring syscalls while allowing non-thread clone`(arch: Arch) {
        val networkPolicies =
            listOf(
                "ProcessPolicyBuilder.denyList().allowNonThreadClone().blockNetwork().build().definition" to ProcessPolicyBuilder
                    .denyList()
                    .allowNonThreadClone()
                    .blockNetwork()
                    .build()
                    .definition,
                "ProcessPolicies.denyNetwork(HOTSPOT_JIT)" to ProcessPolicyBuilder
                    .denyList()
                    .allowNonThreadClone()
                    .blockNetwork()
                    .build()
                    .definition,
                "ProcessPolicies.denyNetwork(NATIVE_IMAGE)" to ProcessPolicyBuilder
                    .denyList()
                    .allowNonThreadClone()
                    .blockNetwork()
                    .denyExecutableMappings()
                    .build()
                    .definition,
            )
        for ((label, policy) in networkPolicies) {
            val program = BpfFilter.build(arch, policy, warnOnUnsafePrctl = false).instructions
            for (ioUring in listOf(Syscall.IO_URING_SETUP, Syscall.IO_URING_ENTER, Syscall.IO_URING_REGISTER)) {
                val nr = ioUring.numberFor(arch)
                if (nr >= 0) {
                    assertNotEquals(
                        NativeConstants.SECCOMP_RET_ALLOW,
                        BpfSymbolicVerifier.verdictForExact(program, arch, nr),
                        "$label ($arch) must block ${ioUring.linuxName}",
                    )
                }
            }
            if (arch[Syscall.CLONE] >= 0) {
                assertEquals(
                    NativeConstants.SECCOMP_RET_ALLOW,
                    BpfSymbolicVerifier.verdictForExact(program, arch, arch[Syscall.CLONE], longArrayOf(0L)),
                    "$label ($arch) must explicitly allow non-thread clone for subprocess spawns",
                )
            }
        }
    }

    @Test
    fun `PURE_COMPUTE keeps openat allowed for Landlock while PURE_COMPUTE_UNSAFE blocks it and both block io_uring`() {
        assertTrue(
            WorkerPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .allowJvmClasspath()
            .build()
            .definition
            .isSyscallAllowed(Syscall.OPENAT),
        )
        assertTrue(
            !ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .block(Syscall.OPENAT)
            .build()
            .definition
            .isSyscallAllowed(Syscall.OPENAT),
        )
        for (ioUring in listOf(Syscall.IO_URING_SETUP, Syscall.IO_URING_ENTER, Syscall.IO_URING_REGISTER)) {
            assertTrue(
                !WorkerPolicyBuilder
                    .denyList()
                    .blockNetwork()
                    .blockProcessCreation()
                    .allowJvmClasspath()
                    .build()
                    .definition
                    .isSyscallAllowed(ioUring),
                "PURE_COMPUTE must block ${ioUring.linuxName}",
            )
            assertTrue(
                !ProcessPolicyBuilder
                .denyList()
                .blockNetwork()
                .blockProcessCreation()
                .build()
                .definition
                .isSyscallAllowed(ioUring),
                    "PURE_COMPUTE_UNSAFE must block ${ioUring.linuxName}",
            )
        }
    }

    @ParameterizedTest(name = "ALLOW_LIST permits monotonic seccomp filter narrowing only on {0}")
    @MethodSource("architectures")
    fun `SeccompMonotonicInspector allows only SET_MODE_FILTER with flags 0 or TSYNC`(arch: Arch) {
        val allowList =
            PolicyBuilder
                .process()
                .defaultAction(SeccompAction.ACT_ERRNO(NativeConstants.EPERM))
                .build()
        val program = BpfFilter.build(arch, allowList, warnOnUnsafePrctl = false).instructions
        val seccompNr = arch.seccompSyscallNumber
        val eperm = NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.EPERM
        val setModeFilter = NativeConstants.SECCOMP_SET_MODE_FILTER.toLong()
        val tsync = NativeConstants.SECCOMP_FILTER_FLAG_TSYNC.toLong()
        val newListener = NativeConstants.SECCOMP_FILTER_FLAG_NEW_LISTENER

        assertEquals(
            NativeConstants.SECCOMP_RET_ALLOW,
            BpfSymbolicVerifier.verdictForExact(program, arch, seccompNr, longArrayOf(setModeFilter, 0L)),
        )
        assertEquals(
            NativeConstants.SECCOMP_RET_ALLOW,
            BpfSymbolicVerifier.verdictForExact(program, arch, seccompNr, longArrayOf(setModeFilter, tsync)),
        )
        assertEquals(
            eperm,
            BpfSymbolicVerifier.verdictForExact(program, arch, seccompNr, longArrayOf(setModeFilter, newListener)),
        )
        assertEquals(
            eperm,
            BpfSymbolicVerifier.verdictForExact(program, arch, seccompNr, longArrayOf(setModeFilter, tsync or newListener)),
        )
        assertEquals(
            eperm,
            BpfSymbolicVerifier.verdictForExact(program, arch, seccompNr, longArrayOf(0L, 0L)),
        )
        assertEquals(
            eperm,
            BpfSymbolicVerifier.verdictForExact(program, arch, seccompNr, longArrayOf(2L, 0L)),
        )
        assertEquals(
            eperm,
            BpfSymbolicVerifier.verdictForExact(program, arch, seccompNr, longArrayOf((1L shl 32) or setModeFilter, 0L)),
        )
        assertEquals(
            eperm,
            BpfSymbolicVerifier.verdictForExact(program, arch, seccompNr, longArrayOf(setModeFilter, (1L shl 32) or tsync)),
        )
    }

    @Test
    fun `FilterInstallationPlanner never emits a vacuous clone-protection delta filter`() {
        val policy =
            PolicyBuilder
                .process()
                .defaultAction(SeccompAction.ACT_ALLOW)
                .build()
        val initial = ContainerState()
        val decision = FilterInstallationPlanner.plan(policy, initial)
        assertTrue(decision is FilterInstallationPlanner.PlanDecision.Install)
        val fragment = (decision as FilterInstallationPlanner.PlanDecision.Install).fragment
        for (arch in listOf(Arch.AMD64, Arch.AARCH64)) {
            val program = BpfFilter.build(arch, fragment, warnOnUnsafePrctl = false).instructions
            val cloneZero = BpfSymbolicVerifier.verdictForExact(program, arch, arch[Syscall.CLONE], longArrayOf(0L))
            assertNotEquals(
                NativeConstants.SECCOMP_RET_ALLOW,
                cloneZero,
                "Installed clone-protection delta filter must actually deny clone(0) on $arch",
            )
        }
    }

    private fun PolicyDefinition<*>.effectiveActionFor(syscall: Syscall): SeccompAction = syscallActions[syscall] ?: defaultAction

    companion object {
        private const val PROT_EXEC = 0x04L
        private const val CLONE_NEWUSER = 0x10000000L
        private const val PR_SET_MM = 35L

        @JvmStatic
        fun architectures(): Stream<Arch> = Stream.of(Arch.AMD64, Arch.AARCH64)

        @JvmStatic
        fun presetCases(): Stream<Array<Any>> {
            val presets =
                listOf(
                    "NO_EXEC" to ProcessPolicyBuilder
                        .denyList()
                        .blockProcessCreation()
                        .build()
                        .definition,
                    "NO_EXEC_HOTSPOT" to ProcessPolicyBuilder
                        .denyList()
                        .blockProcessCreation()
                        .build()
                        .definition,
                    "NO_EXEC_NO_FS_WRITE" to ProcessPolicyBuilder
                        .denyList()
                        .blockProcessCreation()
                        .blockFilesystemMutations()
                        .build()
                        .definition,
                    "NO_NETWORK" to ProcessPolicyBuilder
                        .denyList()
                        .allowNonThreadClone()
                        .blockNetwork()
                        .build()
                        .definition,
                    "DEFAULT_SAFE" to ProcessPolicyBuilder
                        .denyList()
                        .blockProcessCreation()
                        .blockNetwork()
                        .blockFilesystemMutations()
                        .build()
                        .definition,
                    "PURE_COMPUTE_UNSAFE" to ProcessPolicyBuilder
                        .denyList()
                        .blockNetwork()
                        .blockProcessCreation()
                        .build()
                        .definition,
                    "PURE_COMPUTE" to WorkerPolicyBuilder
                        .denyList()
                        .blockNetwork()
                        .blockProcessCreation()
                        .allowJvmClasspath()
                        .build()
                        .definition,
                    "denyProcessCreation(HOTSPOT_JIT)" to ProcessPolicyBuilder
                        .denyList()
                        .blockProcessCreation()
                        .build()
                        .definition,
                    "denyProcessCreation(NATIVE_IMAGE)" to ProcessPolicyBuilder
                        .denyList()
                        .blockProcessCreation()
                        .denyExecutableMappings()
                        .build()
                        .definition,
                    "denyNetwork(HOTSPOT_JIT)" to ProcessPolicyBuilder
                        .denyList()
                        .allowNonThreadClone()
                        .blockNetwork()
                        .build()
                        .definition,
                    "denyNetwork(NATIVE_IMAGE)" to ProcessPolicyBuilder
                        .denyList()
                        .allowNonThreadClone()
                        .blockNetwork()
                        .denyExecutableMappings()
                        .build()
                        .definition,
                )
            return presets
                .flatMap { (name, policy) ->
                    listOf(Arch.AMD64, Arch.AARCH64).map { arch -> arrayOf<Any>(name, policy, arch) }
                }.stream()
        }
    }
}
