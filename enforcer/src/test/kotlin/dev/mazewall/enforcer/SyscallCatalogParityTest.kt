package dev.mazewall.enforcer

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.PolicyBuilder
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.engine.JvmFloorPresets
import dev.mazewall.enforcer.internal.seccomp.BpfFilter
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.platform.syscall.SyscallGroups
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SyscallCatalogParityTest {
    @Test
    fun `presets and process policies stay aligned with SyscallGroups`() {
        val noNetwork = ProcessPolicyBuilder
            .denyList()
            .allowNonThreadClone()
            .blockNetwork()
            .build()
            .definition
        for (sys in SyscallGroups.NETWORK_ALL + SyscallGroups.IO_URING) {
            assertFalse(
                ProcessPolicyBuilder
                .denyList()
                .blockProcessCreation()
                .blockNetwork()
                .blockFilesystemMutations()
                .build()
                .definition
                .isSyscallAllowed(sys),
                "DEFAULT_SAFE must block $sys",
            )
            assertFalse(
                ProcessPolicyBuilder
                .denyList()
                .blockNetwork()
                .blockProcessCreation()
                .build()
                .definition
                .isSyscallAllowed(sys),
                "PURE_COMPUTE_UNSAFE must block $sys",
            )
            assertFalse(noNetwork.isSyscallAllowed(sys), "ProcessPolicies.denyNetwork must block $sys")
        }
        assertFalse(
            ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build()
            .definition
            .isSyscallAllowed(Syscall.MEMFD_CREATE),
        )
        assertFalse(
            ProcessPolicyBuilder
            .denyList()
            .allowNonThreadClone()
            .blockNetwork()
            .build()
            .definition
            .isSyscallAllowed(Syscall.RECVMMSG),
        )
        assertFalse(
            ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .blockNetwork()
            .blockFilesystemMutations()
            .build()
            .definition
            .isSyscallAllowed(Syscall.RECVMMSG),
        )
    }

    @Test
    fun `JvmFloorPresets fullJvmFloor covers ARCH_PRCTL and PKEY_MPROTECT`() {
        val floor = JvmFloorPresets.fullJvmFloor().toSet()
        assertTrue(Syscall.ARCH_PRCTL in floor, "fullJvmFloor must include ARCH_PRCTL")
        assertTrue(Syscall.PKEY_MPROTECT in floor, "fullJvmFloor must include PKEY_MPROTECT")
    }

    @Test
    fun `applyIoUringRules blocks io_uring on any restriction unless opted out and combine requires all`() {
        val restrictedDefault =
            PolicyBuilder<PolicyScope.ThreadLocalOnly>()
                .block(Syscall.GETPPID)
                .build()
        for (sys in SyscallGroups.IO_URING) {
            assertFalse(restrictedDefault.isSyscallAllowed(sys), "Restricted policy must block $sys by default")
        }

        val optedOut =
            PolicyBuilder<PolicyScope.ThreadLocalOnly>()
                .apply { allowIoUringWithKernelRestriction = true }
                .block(Syscall.GETPPID)
                .build()
        assertTrue(optedOut.allowIoUringWithKernelRestriction)
        for (sys in SyscallGroups.IO_URING) {
            assertTrue(optedOut.isSyscallAllowed(sys), "Opted-out policy must keep $sys allowed")
        }

        val inheritedOptOut =
            PolicyBuilder<PolicyScope.ThreadLocalOnly>()
                .base(optedOut)
                .build()
        assertTrue(inheritedOptOut.allowIoUringWithKernelRestriction)

        val combinedBothOptOut = PolicyDefinition.combine(optedOut, inheritedOptOut)
        assertTrue(combinedBothOptOut.allowIoUringWithKernelRestriction)
        assertTrue(combinedBothOptOut.isSyscallAllowed(Syscall.IO_URING_SETUP))

        val combinedMixed = PolicyDefinition.combine(optedOut, restrictedDefault)
        assertFalse(combinedMixed.allowIoUringWithKernelRestriction)
        for (sys in SyscallGroups.IO_URING) {
            assertEquals(SeccompAction.ACT_ERRNO(), combinedMixed.syscallActions[sys])
        }
    }

    @Test
    fun `BpfFilter getJvmCriticalNrs matches SyscallGroups JVM_CRITICAL on AMD64 and AARCH64`() {
        for (arch in listOf(Arch.AMD64, Arch.AARCH64)) {
            val expected =
                SyscallGroups.JVM_CRITICAL
                    .map { it.numberFor(arch) }
                    .filter { it >= 0 }
                    .toSet()
            assertEquals(expected, BpfFilter.getJvmCriticalNrs(arch))
        }
    }

    @Test
    fun `BpfFilter validateNotifyActions accepts supervisable syscalls and rejects GETPID`() {
        for (arch in listOf(Arch.AMD64, Arch.AARCH64)) {
            val supervised =
                PolicyBuilder<PolicyScope.ThreadLocalOnly>()
                    .addAction(
                        SeccompAction.ACT_NOTIFY,
                        Syscall.OPEN,
                        Syscall.OPENAT,
                        Syscall.OPENAT2,
                        Syscall.CONNECT,
                        Syscall.EXECVE,
                        Syscall.EXECVEAT,
                    ).addAction(SeccompAction.ACT_ERRNO(), Syscall.CREAT)
                    .build()
            val program = BpfFilter.build(arch, supervised, warnOnUnsafePrctl = false)
            assertTrue(program.instructions.isNotEmpty())

            val unsupported =
                PolicyBuilder<PolicyScope.ThreadLocalOnly>()
                    .addAction(SeccompAction.ACT_NOTIFY, Syscall.GETPID)
                    .build()
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException::class.java) {
                BpfFilter.build(arch, unsupported, warnOnUnsafePrctl = false)
            }
        }
    }

    @Test
    fun `BpfFilter emitBst enforces large blocked sets across AMD64 and AARCH64`() {
        val blocked = SyscallGroups.FS_MUTATE_ALL + SyscallGroups.NETWORK_ALL + SyscallGroups.IO_URING
        val policy =
            PolicyBuilder<PolicyScope.ThreadLocalOnly>()
                .blockAll(blocked)
                .build()
        for (arch in listOf(Arch.AMD64, Arch.AARCH64)) {
            val program = BpfFilter.build(arch, policy, warnOnUnsafePrctl = false)
            for (sys in blocked) {
                val nr = sys.numberFor(arch)
                if (nr >= 0) {
                    val result = dev.mazewall.platform.seccomp.BpfSimulator
                        .simulate(program.instructions, nr, arch)
                    assertEquals(
                        dev.mazewall.ffi.NativeConstants.SECCOMP_RET_ERRNO or dev.mazewall.ffi.NativeConstants.EPERM,
                        result,
                        "Expected EPERM for $sys (nr=$nr) on $arch",
                    )
                }
            }
            val getpidResult = dev.mazewall.platform.seccomp.BpfSimulator
                .simulate(program.instructions, Syscall.GETPID.numberFor(arch), arch)
            assertEquals(dev.mazewall.ffi.NativeConstants.SECCOMP_RET_ALLOW, getpidResult)
        }
    }

    @Test
    fun `WorkerPolicyBuilder allowFsReadWrite grants read and write and blocks io_uring`() {
        val targetDir =
            java.nio.file.Files
                .createTempDirectory("mw-rw-test")
        try {
            val target = targetDir.toFile()
            val policy =
                dev.mazewall.enforcer.api.WorkerPolicyBuilder
                    .denyList()
                    .denyExecutableMappings()
                    .allowFsReadWrite(target)
                    .build()
                    .definition
            val expected =
                dev.mazewall.platform.lifecycle.SandboxedPath
                    .of(target.absolutePath)
            assertTrue(expected in policy.allowedFsReadPaths)
            assertTrue(expected in policy.allowedFsWritePaths)
            for (sys in SyscallGroups.IO_URING) {
                assertFalse(policy.isSyscallAllowed(sys))
            }
        } finally {
            java.nio.file.Files
                .deleteIfExists(targetDir)
        }
    }

    @Test
    fun `SubprocessSeccompComposer install sets NO_NEW_PRIVS and invokes seccomp filter`() {
        val prctlCommands = mutableListOf<dev.mazewall.platform.syscall.PrctlCommand>()
        var seccompCalls = 0
        val mockEngine =
            MockNativeEngine().apply {
                process.onPrctl = { cmd ->
                    prctlCommands += cmd
                    dev.mazewall.platform.engine.LinuxNative.SyscallResult
                        .Success(0L)
                }
                onSyscall = { nr, op, _, _, _, _, _ ->
                    if (nr == Arch.AMD64.seccompSyscallNumber.toLong() &&
                        op.asLong == dev.mazewall.ffi.NativeConstants.SECCOMP_SET_MODE_FILTER
                            .toLong()
                    ) {
                        seccompCalls++
                    }
                    dev.mazewall.platform.engine.LinuxNative.SyscallResult
                        .Success(0L)
                }
            }
        val program =
            BpfFilter.build(
                Arch.AMD64,
                PolicyBuilder<PolicyScope.ThreadLocalOnly>().build(),
                warnOnUnsafePrctl = false,
            )
        dev.mazewall.seccomp.SubprocessSeccompComposer
            .install(program, Arch.AMD64, mockEngine)
        assertTrue(prctlCommands.any { it is dev.mazewall.platform.syscall.PrctlCommand.SetNoNewPrivs })
        assertEquals(1, seccompCalls)
    }
}
