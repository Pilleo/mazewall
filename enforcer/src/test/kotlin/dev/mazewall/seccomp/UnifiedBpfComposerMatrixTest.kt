@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.ProcessDegradedPolicy
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.TcpPortPolicy
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.enforcer.api.tcpConnectPolicy
import dev.mazewall.enforcer.internal.seccomp.BpfFilter
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.seccomp.BpfInstruction
import dev.mazewall.platform.seccomp.BpfSimulator
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import io.kotest.property.Arb
import io.kotest.property.arbitrary.arbitrary
import io.kotest.property.arbitrary.boolean
import io.kotest.property.arbitrary.int
import io.kotest.property.arbitrary.list
import io.kotest.property.arbitrary.stringPattern
import io.kotest.property.checkAll
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

/**
 * Unified formal invariant matrix over all 5 Mazewall Seccomp composers plus Kotest algebraic
 * monotonicity and `Policy.combine` semilattice laws.
 */
class UnifiedBpfComposerMatrixTest {
    data class ComposerCase(
        val label: String,
        val arch: Arch,
        val hardened: Boolean,
        val program: List<BpfInstruction>,
    ) {
        override fun toString(): String = "$label [$arch]"
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("allComposerCases")
    fun `composer satisfies unified formal invariant matrix`(case: ComposerCase) {
        val paths = BpfSymbolicVerifier.extractPaths(case.program)
        assertTrue(paths.isNotEmpty(), "${case.label} (${case.arch}): expected non-empty return paths")
        assertWrongArchRejected(case)
        assertClone3ReturnsEnosys(case, paths)
        assertTrue(
            BpfSymbolicVerifier.cloneThreadAlwaysAllowed(case.program, case.arch),
            "${case.label} (${case.arch}): clone(CLONE_THREAD) must always be ACT_ALLOW",
        )
        assertJvmFloorAllowed(case, paths)
        assertNonExecMemoryAllowed(case)
        if (case.hardened) {
            assertHardenedSurfaceDenied(case)
        }
    }

    private fun assertWrongArchRejected(case: ComposerCase) {
        val wrongAudit = 0x40000003 // AUDIT_ARCH_I386
        val verdict = BpfSimulator.simulate(case.program, case.arch[Syscall.GETTID], wrongAudit, LongArray(6))
        assertNotEquals(
            NativeConstants.SECCOMP_RET_ALLOW,
            verdict,
            "${case.label} (${case.arch}): wrong arch must never return ACT_ALLOW",
        )
    }

    private fun assertClone3ReturnsEnosys(
        case: ComposerCase,
        paths: List<BpfSymbolicVerifier.ReturnPath>,
    ) {
        if (case.arch[Syscall.CLONE3] < 0) return
        val verdicts = BpfSymbolicVerifier.possibleVerdictsFor(paths, case.arch, case.arch[Syscall.CLONE3])
        assertEquals(
            setOf(NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.ENOSYS),
            verdicts,
            "${case.label} (${case.arch}): clone3 must unconditionally return ENOSYS",
        )
    }

    private fun assertJvmFloorAllowed(
        case: ComposerCase,
        paths: List<BpfSymbolicVerifier.ReturnPath>,
    ) {
        val floor =
            listOf(
                Syscall.FUTEX,
                Syscall.RT_SIGRETURN,
                Syscall.EXIT_GROUP,
                Syscall.GETTID,
                Syscall.CLOSE,
                Syscall.SCHED_YIELD,
                Syscall.RT_SIGACTION,
                Syscall.RT_SIGPROCMASK,
                Syscall.MADVISE,
            )
        for (syscall in floor) {
            val nr = syscall.numberFor(case.arch)
            if (nr < 0) continue
            val verdicts = BpfSymbolicVerifier.possibleVerdictsFor(paths, case.arch, nr)
            assertEquals(
                setOf(NativeConstants.SECCOMP_RET_ALLOW),
                verdicts,
                "${case.label} (${case.arch}): JVM floor ${syscall.linuxName} must always be ACT_ALLOW",
            )
        }
    }

    private fun assertNonExecMemoryAllowed(case: ComposerCase) {
        val rw = 0x01L or 0x02L // PROT_READ | PROT_WRITE
        if (case.arch[Syscall.MMAP] >= 0) {
            assertEquals(
                NativeConstants.SECCOMP_RET_ALLOW,
                BpfSymbolicVerifier.verdictForExact(case.program, case.arch, case.arch[Syscall.MMAP], longArrayOf(0L, 4096L, rw, 0x22L, -1L, 0L)),
                "${case.label} (${case.arch}): non-exec mmap(RW) must be allowed",
            )
        }
        if (case.arch[Syscall.MPROTECT] >= 0) {
            assertEquals(
                NativeConstants.SECCOMP_RET_ALLOW,
                BpfSymbolicVerifier.verdictForExact(case.program, case.arch, case.arch[Syscall.MPROTECT], longArrayOf(0x1000L, 4096L, rw)),
                "${case.label} (${case.arch}): non-exec mprotect(RW) must be allowed",
            )
        }
    }

    private fun assertHardenedSurfaceDenied(case: ComposerCase) {
        val deniedSyscalls =
            listOf(
                Syscall.IO_URING_SETUP,
                Syscall.IO_URING_ENTER,
                Syscall.IO_URING_REGISTER,
                Syscall.PTRACE,
                Syscall.PROCESS_VM_WRITEV,
                Syscall.UNSHARE,
                Syscall.SETNS,
                Syscall.MOUNT,
                Syscall.UMOUNT2,
                Syscall.CHROOT,
                Syscall.BPF,
                Syscall.USERFAULTFD,
                Syscall.KEYCTL,
                Syscall.MEMFD_CREATE,
                Syscall.MEMFD_SECRET,
            )
        for (syscall in deniedSyscalls) {
            val nr = syscall.numberFor(case.arch)
            if (nr < 0) continue
            assertNotEquals(
                NativeConstants.SECCOMP_RET_ALLOW,
                BpfSymbolicVerifier.verdictForExact(case.program, case.arch, nr),
                "${case.label} (${case.arch}): hardened composer must deny ${syscall.linuxName}",
            )
        }
        val deniedExtras =
            listOf(
                Syscall.KEXEC_LOAD,
                Syscall.KEXEC_FILE_LOAD,
                Syscall.LSM_SET_SELF_ATTR,
                Syscall.OPEN_BY_HANDLE_AT,
                Syscall.FSCONFIG,
                Syscall.FSMOUNT,
                Syscall.FSPICK,
                Syscall.MOUNT_SETATTR,
                Syscall.OPEN_TREE_ATTR,
                Syscall.QUOTACTL_FD,
                Syscall.DELETE_MODULE,
                Syscall.FCHROOT,
            )
        for (extra in deniedExtras) {
            val nr = extra.numberFor(case.arch)
            if (nr < 0) continue
            assertNotEquals(
                NativeConstants.SECCOMP_RET_ALLOW,
                BpfSymbolicVerifier.verdictForExact(case.program, case.arch, nr),
                "${case.label} (${case.arch}): hardened composer must deny ${extra.linuxName}",
            )
        }
    }

    @Test
    fun `Kotest property verifies BPF stacking monotonicity and Policy combine semilattice laws`(): Unit =
        runBlocking {
            val pathArb = Arb.stringPattern("/[a-z]{1,4}(/[a-z]{1,4})?")
            val policyArb = arbitrary {
                val builder = WorkerPolicyBuilder.denyList()
                Arb.list(pathArb, 0..2).bind().forEach { builder.allowFsRead(it) }
                Arb.list(pathArb, 0..2).bind().forEach { builder.allowFsWrite(it) }
                if (Arb.boolean().bind()) {
                    builder.tcpConnectPolicy(TcpPortPolicy.AllowPorts(Arb.list(Arb.int(1..65_535), 0..2).bind().toSet()))
                }
                if (Arb.boolean().bind()) builder.block(Syscall.SOCKET)
                if (Arb.boolean().bind()) builder.block(Syscall.EXECVE)
                if (Arb.boolean().bind()) builder.block(Syscall.UNLINK)
                builder.build()
            }
            val probeSyscalls = listOf(Syscall.SOCKET, Syscall.EXECVE, Syscall.UNLINK, Syscall.FUTEX, Syscall.GETTID)
            checkAll(100, policyArb, policyArb, policyArb) { p1, p2, p3 ->
                assertCombineIdempotent(p1, probeSyscalls)
                assertCombineCommutativeAndAssociative(p1, p2, p3)
                assertBpfMonotonicity(p1, p2, probeSyscalls)
            }
        }

    private fun assertCombineIdempotent(
        policy: Policy<*, dev.mazewall.enforcer.api.Uncompiled>,
        probes: List<Syscall>,
    ) {
        val idem = Policy.combine(policy, policy)
        assertEquals(policy.enforceLandlock, idem.enforceLandlock)
        assertEquals(policy.allowedFsReadPaths, idem.allowedFsReadPaths)
        assertEquals(policy.allowedFsWritePaths, idem.allowedFsWritePaths)
        assertEquals(policy.allowedFsExecutePaths, idem.allowedFsExecutePaths)
        assertEquals(policy.tcpConnectPolicy, idem.tcpConnectPolicy)
        for (arch in listOf(Arch.AMD64, Arch.AARCH64)) {
            val origBpf = BpfFilter.build(arch, policy.definition, warnOnUnsafePrctl = false).instructions
            val idemBpf = BpfFilter.build(arch, idem.definition, warnOnUnsafePrctl = false).instructions
            for (syscall in probes) {
                val nr = syscall.numberFor(arch)
                if (nr < 0) continue
                assertEquals(
                    BpfSymbolicVerifier.verdictForExact(origBpf, arch, nr),
                    BpfSymbolicVerifier.verdictForExact(idemBpf, arch, nr),
                )
            }
        }
    }

    private fun assertCombineCommutativeAndAssociative(
        p1: Policy<*, dev.mazewall.enforcer.api.Uncompiled>,
        p2: Policy<*, dev.mazewall.enforcer.api.Uncompiled>,
        p3: Policy<*, dev.mazewall.enforcer.api.Uncompiled>,
    ) {
        val ab = Policy.combine(p1, p2)
        val ba = Policy.combine(p2, p1)
        assertEquals(ab.enforceLandlock, ba.enforceLandlock)
        assertEquals(ab.tcpConnectPolicy, ba.tcpConnectPolicy)
        assertEquals(ab.allowedFsReadPaths, ba.allowedFsReadPaths)
        assertEquals(ab.allowedFsWritePaths, ba.allowedFsWritePaths)

        val abC = Policy.combine(ab, p3)
        val aBc = Policy.combine(p1, Policy.combine(p2, p3))
        assertEquals(abC.enforceLandlock, aBc.enforceLandlock)
        assertEquals(abC.tcpConnectPolicy, aBc.tcpConnectPolicy)
        assertEquals(abC.allowedFsReadPaths, aBc.allowedFsReadPaths)
        assertEquals(abC.allowedFsWritePaths, aBc.allowedFsWritePaths)
    }

    private fun assertBpfMonotonicity(
        p1: Policy<*, dev.mazewall.enforcer.api.Uncompiled>,
        p2: Policy<*, dev.mazewall.enforcer.api.Uncompiled>,
        probes: List<Syscall>,
    ) {
        val combined = Policy.combine(p1, p2)
        for (arch in listOf(Arch.AMD64, Arch.AARCH64)) {
            val b1 = BpfFilter.build(arch, p1.definition, warnOnUnsafePrctl = false).instructions
            val b2 = BpfFilter.build(arch, p2.definition, warnOnUnsafePrctl = false).instructions
            val bc = BpfFilter.build(arch, combined.definition, warnOnUnsafePrctl = false).instructions
            assertTrue(BpfSymbolicVerifier.cloneThreadAlwaysAllowed(bc, arch))
            for (syscall in probes) {
                val nr = syscall.numberFor(arch)
                if (nr < 0) continue
                val v1 = BpfSymbolicVerifier.verdictForExact(b1, arch, nr)
                val v2 = BpfSymbolicVerifier.verdictForExact(b2, arch, nr)
                val vc = BpfSymbolicVerifier.verdictForExact(bc, arch, nr)
                if (v1 != NativeConstants.SECCOMP_RET_ALLOW || v2 != NativeConstants.SECCOMP_RET_ALLOW) {
                    assertNotEquals(
                        NativeConstants.SECCOMP_RET_ALLOW,
                        vc,
                        "Policy.combine widened ${syscall.linuxName} on $arch (v1=$v1, v2=$v2, vc=$vc)",
                    )
                }
            }
        }
    }

    companion object {
        @JvmStatic
        fun allComposerCases(): Stream<ComposerCase> =
            buildList {
                for (arch in listOf(Arch.AMD64, Arch.AARCH64)) {
                    val presets =
                        listOf(
                            "BpfFilter(NO_EXEC)" to ProcessPolicyBuilder
                                .denyList()
                                .blockProcessCreation()
                                .build()
                                .definition,
                            "BpfFilter(NO_EXEC_HOTSPOT)" to ProcessPolicyBuilder
                                .denyList()
                                .blockProcessCreation()
                                .build()
                                .definition,
                            "BpfFilter(NO_EXEC_NO_FS_WRITE)" to ProcessPolicyBuilder
                                .denyList()
                                .blockProcessCreation()
                                .blockFilesystemMutations()
                                .build()
                                .definition,
                            "BpfFilter(NO_NETWORK)" to ProcessPolicyBuilder
                                .denyList()
                                .allowNonThreadClone()
                                .blockNetwork()
                                .build()
                                .definition,
                            "BpfFilter(DEFAULT_SAFE)" to ProcessPolicyBuilder
                                .denyList()
                                .blockProcessCreation()
                                .blockNetwork()
                                .blockFilesystemMutations()
                                .build()
                                .definition,
                            "BpfFilter(PURE_COMPUTE_UNSAFE)" to ProcessPolicyBuilder
                                .denyList()
                                .blockNetwork()
                                .blockProcessCreation()
                                .build()
                                .definition,
                            "BpfFilter(PURE_COMPUTE)" to WorkerPolicyBuilder
                                .denyList()
                                .blockNetwork()
                                .blockProcessCreation()
                                .allowJvmClasspath()
                                .build()
                                .definition,
                            "BpfFilter(denyProcessCreation HOTSPOT)" to ProcessPolicyBuilder
                                .denyList()
                                .blockProcessCreation()
                                .build()
                                .definition,
                            "BpfFilter(denyProcessCreation NATIVE)" to ProcessPolicyBuilder
                                .denyList()
                                .blockProcessCreation()
                                .denyExecutableMappings()
                                .build()
                                .definition,
                            "BpfFilter(denyNetwork HOTSPOT)" to ProcessPolicyBuilder
                                .denyList()
                                .allowNonThreadClone()
                                .blockNetwork()
                                .build()
                                .definition,
                            "BpfFilter(denyNetwork NATIVE)" to ProcessPolicyBuilder
                                .denyList()
                                .allowNonThreadClone()
                                .blockNetwork()
                                .denyExecutableMappings()
                                .build()
                                .definition,
                        )
                    presets.forEach { (name, policy) ->
                        add(ComposerCase(name, arch, hardened = false, BpfFilter.build(arch, policy, warnOnUnsafePrctl = false).instructions))
                    }
                    add(ComposerCase("PortalWorker", arch, hardened = true, PortalWorkerSeccompComposer.compile(arch, selfPid = 4242).instructions))
                    for (tcp in listOf(false, true)) {
                        for (fork in listOf(false, true)) {
                            add(
                                ComposerCase(
                                    "SealedSpawner(tcp=$tcp,fork=$fork)",
                                    arch,
                                    hardened = true,
                                    SealedSpawnerSeccompComposer
                                        .compile(
                                        arch = arch,
                                        hostTarget = ProtectedProcessTarget(1000, 1000),
                                        allowTcpConnect = tcp,
                                        allowDynamicSharedLibs = false,
                                        allowChildFork = fork,
                                    ).instructions,
                                ),
                            )
                        }
                    }
                    val netPolicies =
                        listOf(
                            "DenyAll" to ProcessNetworkPolicy.DenyAll,
                            "AllowTcp(443)" to ProcessNetworkPolicy.AllowTcpConnect(setOf(443)),
                            "Unrestricted" to ProcessNetworkPolicy.Unrestricted,
                        )
                    for ((netName, netPolicy) in netPolicies) {
                        add(
                            ComposerCase(
                                "Subprocess($netName)",
                                arch,
                                hardened = true,
                                SubprocessSeccompComposer.compile(arch, 1000, 1000, netPolicy, ProcessDegradedPolicy.STRICT).instructions,
                            ),
                        )
                    }
                    for (role in UserNotifDaemonRole.entries) {
                        add(
                            ComposerCase(
                                "UserNotifDaemon(${role.name})",
                                arch,
                                hardened = true,
                                UserNotifDaemonSeccompComposer.compile(arch, role, hostTargetPid = 1000, hostTargetPgid = 1000).instructions,
                            ),
                        )
                    }
                }
            }.stream()
    }
}
