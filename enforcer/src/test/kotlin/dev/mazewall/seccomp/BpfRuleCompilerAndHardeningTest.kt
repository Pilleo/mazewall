@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.PolicyBuilder
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.ProcessDegradedPolicy
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.internal.seccomp.BpfFilter
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.seccomp.BpfSimulator
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import kotlin.test.assertFailsWith

internal class BpfRuleCompilerAndHardeningTest {
    private val eperm = NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.EPERM

    @ParameterizedTest
    @ValueSource(strings = ["amd64", "aarch64"])
    fun `BpfRuleCompiler chunks large denylists safely below 8-bit jump limit`(archName: String) {
        val arch = if (archName == "amd64") Arch.AMD64 else Arch.AARCH64
        val critical = BpfFilter.getJvmCriticalNrs(arch)
        val manyNrs = (0..320).filter { it !in critical }.take(260)
        val program =
            BpfRuleCompiler.compile(
                BpfRuleSet(
                    arch = arch,
                    actionGroups =
                        listOf(
                            BpfActionGroup(
                                action = SeccompAction.ACT_ERRNO(NativeConstants.EPERM),
                                extraNumbers = manyNrs,
                                labelPrefix = "huge_test",
                            ),
                        ),
                    chunkSize = BpfRuleCompiler.DEFAULT_CHUNK_SIZE,
                ),
            )
        assertTrue(program.instructions.isNotEmpty())
        assertEquals(eperm, BpfSimulator.simulate(program.instructions, manyNrs.first(), arch.audit))
        assertEquals(eperm, BpfSimulator.simulate(program.instructions, manyNrs.last(), arch.audit))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, BpfSimulator.simulate(program.instructions, arch[Syscall.FUTEX], arch.audit))
    }

    @Test
    fun `BpfRuleCompiler rejects duplicate custom rules, conflicting actions, JVM floor overlap, and oversized chunks`() {
        val arch = Arch.AMD64
        assertFailsWith<IllegalArgumentException> {
            BpfRuleCompiler.compile(BpfRuleSet(arch = arch, chunkSize = 101))
        }
        assertFailsWith<IllegalArgumentException> {
            BpfRuleCompiler.compile(
                BpfRuleSet(
                    arch = arch,
                    customRules =
                        listOf(
                            BpfCustomRule(syscalls = listOf(Syscall.EXECVE), label = "a") { deny(NativeConstants.EPERM) },
                            BpfCustomRule(syscalls = listOf(Syscall.EXECVE), label = "b") { deny(NativeConstants.EPERM) },
                        ),
                ),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            BpfRuleCompiler.compile(
                BpfRuleSet(
                    arch = arch,
                    actionGroups =
                        listOf(
                            BpfActionGroup(SeccompAction.ACT_ERRNO(NativeConstants.EPERM), listOf(Syscall.EXECVE), labelPrefix = "g1"),
                            BpfActionGroup(SeccompAction.ACT_NOTIFY, listOf(Syscall.EXECVE), labelPrefix = "g2"),
                        ),
                ),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            BpfRuleCompiler.compile(
                BpfRuleSet(
                    arch = arch,
                    actionGroups =
                        listOf(
                            BpfActionGroup(SeccompAction.ACT_ERRNO(NativeConstants.EPERM), listOf(Syscall.FUTEX), labelPrefix = "floor"),
                        ),
                ),
            )
        }
    }

    @ParameterizedTest
    @ValueSource(strings = ["amd64", "aarch64"])
    fun `MaskEquals rejects upper-32-bit CLONE_INTO_CGROUP flag instead of emitting vacuous AND 0`(archName: String) {
        val arch = if (archName == "amd64") Arch.AMD64 else Arch.AARCH64
        val policy = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .block(Syscall.CLONE)
            .build()
        val insns = BpfFilter.build(arch, policy.definition).instructions
        val cloneNr = arch[Syscall.CLONE]
        val cloneIntoCgroup = (1L shl 33) or 0x00010000L
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, BpfSimulator.simulate(insns, cloneNr, arch.audit, longArrayOf(0x00010000L)))
        assertEquals(eperm, BpfSimulator.simulate(insns, cloneNr, arch.audit, longArrayOf(cloneIntoCgroup)))
        assertEquals(
            eperm,
            BpfSimulator.simulate(insns, arch[Syscall.MMAP], arch.audit, longArrayOf(0L, 4096L, (1L shl 32) or 3L)),
        )
    }

    @Test
    fun `CREAT is enforced in open supervised alias symmetry on amd64`() {
        val policy =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_ALLOW)
                .addAction(SeccompAction.ACT_NOTIFY, Syscall.OPENAT)
                .addAction(SeccompAction.ACT_ERRNO(NativeConstants.EPERM), Syscall.OPEN)
                .addAction(SeccompAction.ACT_ERRNO(NativeConstants.EPERM), Syscall.OPENAT2)
                .build()
        val err = assertFailsWith<IllegalArgumentException> { BpfFilter.build(Arch.AMD64, policy.definition) }
        assertTrue(err.message.orEmpty().contains("Asymmetric ACT_NOTIFY"))
        assertTrue(err.message.orEmpty().contains(arch[Syscall.CREAT].toString()))
    }

    @ParameterizedTest
    @ValueSource(strings = ["amd64", "aarch64"])
    fun `SubprocessSeccompComposer closes prctl, AllowTcpConnect server sockets, TIOCSTI, TIOCLINUX, and argHi gaps`(archName: String) {
        val arch = if (archName == "amd64") Arch.AMD64 else Arch.AARCH64
        val insns =
            SubprocessSeccompComposer
                .compile(
                    arch = arch,
                    parentTgid = 1234,
                    parentPgid = 1234,
                    networkPolicy = ProcessNetworkPolicy.AllowTcpConnect(setOf(443)),
                    degradedPolicy = ProcessDegradedPolicy.STRICT,
                ).instructions
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, BpfSimulator.simulate(insns, arch[Syscall.PRCTL], arch.audit, longArrayOf(NativeConstants.PR_GET_NAME.toLong())))
        assertEquals(eperm, BpfSimulator.simulate(insns, arch[Syscall.PRCTL], arch.audit, longArrayOf(NativeConstants.PR_SET_DUMPABLE.toLong(), 1L)))
        assertEquals(eperm, BpfSimulator.simulate(insns, arch[Syscall.PRCTL], arch.audit, longArrayOf((1L shl 32) or NativeConstants.PR_GET_NAME.toLong())))

        for (serverSyscall in listOf(Syscall.BIND, Syscall.LISTEN, Syscall.ACCEPT, Syscall.ACCEPT4)) {
            assertEquals(eperm, BpfSimulator.simulate(insns, arch[serverSyscall], arch.audit), "Expected EPERM for $serverSyscall under AllowTcpConnect")
        }

        assertEquals(eperm, BpfSimulator.simulate(insns, arch[Syscall.IOCTL], arch.audit, longArrayOf(0L, SeccompComposerPrimitives.TIOCSTI.toLong(), 0L)))
        assertEquals(eperm, BpfSimulator.simulate(insns, arch[Syscall.IOCTL], arch.audit, longArrayOf(0L, SeccompComposerPrimitives.TIOCLINUX.toLong(), 0L)))

        // fcntl(F_SETFL) argHi(2) != 0 denied
        assertEquals(
            eperm,
            BpfSimulator.simulate(insns, arch[Syscall.FCNTL], arch.audit, longArrayOf(3L, NativeConstants.F_SETFL.toLong(), (1L shl 32) or NativeConstants.O_NONBLOCK)),
        )
        // prlimit64 argHi(0) != 0 denied
        assertEquals(eperm, BpfSimulator.simulate(insns, arch[Syscall.PRLIMIT64], arch.audit, longArrayOf(1L shl 32, 0L, 0L, 0L)))
        // clone argHi(0) != 0 denied
        assertEquals(eperm, BpfSimulator.simulate(insns, arch[Syscall.CLONE], arch.audit, longArrayOf((1L shl 33) or 0x00010000L)))
    }

    @ParameterizedTest
    @ValueSource(strings = ["amd64", "aarch64"])
    fun `UserNotifDaemonSeccompComposer denies addressed SENDTO for accepting roles and guards KILL when hostTargetPid is null`(archName: String) {
        val arch = if (archName == "amd64") Arch.AMD64 else Arch.AARCH64
        for (role in UserNotifDaemonRole.entries) {
            val insns = UserNotifDaemonSeccompComposer.compile(arch, role, hostTargetPid = null, hostTargetPgid = null).instructions
            if (role.allowAccept) {
                assertEquals(
                    eperm,
                    BpfSimulator.simulate(insns, arch[Syscall.SENDTO], arch.audit, longArrayOf(3L, 0L, 1L, 0L, 0x1000L, 0L)),
                    "Expected addressed SENDTO EPERM for ${role.name}",
                )
                assertEquals(
                    eperm,
                    BpfSimulator.simulate(insns, arch[Syscall.SENDTO], arch.audit, longArrayOf(3L, 0L, 1L, 0L, 1L shl 32, 0L)),
                    "Expected high-word SENDTO EPERM for ${role.name}",
                )
                assertEquals(
                    eperm,
                    BpfSimulator.simulate(insns, arch[Syscall.SENDTO], arch.audit, longArrayOf(3L, 0L, 1L, 0L, 0L, 16L)),
                    "Expected non-zero addrlen SENDTO EPERM for ${role.name}",
                )
                assertEquals(
                    NativeConstants.SECCOMP_RET_ALLOW,
                    BpfSimulator.simulate(insns, arch[Syscall.SENDTO], arch.audit, longArrayOf(3L, 0L, 1L, 0L, 0L, 0L)),
                )
            } else {
                assertEquals(eperm, BpfSimulator.simulate(insns, arch[Syscall.SENDTO], arch.audit), "Expected SENDTO EPERM for ${role.name}")
            }
            assertEquals(eperm, BpfSimulator.simulate(insns, arch[Syscall.KILL], arch.audit, longArrayOf(0L, 9L)), "Expected KILL(0) EPERM for ${role.name}")
            assertEquals(eperm, BpfSimulator.simulate(insns, arch[Syscall.KILL], arch.audit, longArrayOf(-1L, 9L)), "Expected KILL(-1) EPERM for ${role.name}")
            assertEquals(eperm, BpfSimulator.simulate(insns, arch[Syscall.TGKILL], arch.audit, longArrayOf(0L, 1L, 9L)), "Expected TGKILL(0) EPERM for ${role.name}")
            assertEquals(eperm, BpfSimulator.simulate(insns, arch[Syscall.SETPGID], arch.audit, longArrayOf(1234L, 0L)), "Expected SETPGID(non-zero) EPERM for ${role.name}")
        }
    }

    @Test
    fun `PolicyBuilder preserves explicit ACT_NOTIFY and ACT_LOG on OPEN family when Landlock is enabled`() {
        val notifyPolicy =
            PolicyBuilder<PolicyScope.ThreadLocalOnly>()
                .addAction(SeccompAction.ACT_NOTIFY, Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2)
                .allowFsRead("/tmp")
                .build()
        assertEquals(SeccompAction.ACT_NOTIFY, notifyPolicy.syscallActions[Syscall.OPEN])
        assertEquals(SeccompAction.ACT_NOTIFY, notifyPolicy.syscallActions[Syscall.OPENAT])
        assertEquals(SeccompAction.ACT_NOTIFY, notifyPolicy.syscallActions[Syscall.OPENAT2])

        val logPolicy =
            PolicyBuilder<PolicyScope.ThreadLocalOnly>()
                .addAction(SeccompAction.ACT_LOG, Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2)
                .allowFsRead("/tmp")
                .build()
        assertEquals(SeccompAction.ACT_LOG, logPolicy.syscallActions[Syscall.OPEN])
        assertEquals(SeccompAction.ACT_LOG, logPolicy.syscallActions[Syscall.OPENAT])
        assertEquals(SeccompAction.ACT_LOG, logPolicy.syscallActions[Syscall.OPENAT2])
    }

    private val arch: Arch = Arch.AMD64
}
