package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.internal.ffi.RealPlatformProvider
import dev.mazewall.enforcer.internal.seccomp.BpfFilter
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class SupervisorBpfCompilationTest {
    private val arch = Arch.AMD64

    @ParameterizedTest
    @ValueSource(strings = ["amd64", "aarch64"])
    fun `unsupported supervised operations are rejected during compilation`(architecture: String) {
        val arch = if (architecture == "amd64") Arch.AMD64 else Arch.AARCH64
        val policy = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .addAction(SeccompAction.ACT_NOTIFY, Syscall.UNLINKAT)
            .build()
        assertFailsWith<IllegalArgumentException> { BpfFilter.build(arch, policy.definition) }
    }

    @Test
    fun `default notify cannot dispatch unhandled operations`() {
        val policy = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .defaultAction(SeccompAction.ACT_NOTIFY)
            .build()
        assertFailsWith<IllegalArgumentException> { BpfFilter.build(arch, policy.definition) }
    }

    @Test
    fun `profiler can observe operations without enforcement handlers`() {
        val policy = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .addAction(SeccompAction.ACT_NOTIFY, Syscall.UNLINKAT)
            .build()
        val program = BpfFilter.build(arch, policy.definition, profilingMode = true)
        assertTrue(program.instructions.isNotEmpty())
    }

    @Test
    fun `policy builder with supervise produces notify action in bpf filter`() {
        val policy = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .addAction(SeccompAction.ACT_NOTIFY, Syscall.OPEN)
            .addAction(SeccompAction.ACT_NOTIFY, Syscall.OPENAT)
            .addAction(SeccompAction.ACT_NOTIFY, Syscall.OPENAT2)
            .addAction(SeccompAction.ACT_ERRNO(NativeConstants.EPERM), Syscall.CREAT)
            .addAction(SeccompAction.ACT_NOTIFY, Syscall.CONNECT)
            .build()

        assertTrue(policy.definition.hasSupervisedSyscalls)

        val program = BpfFilter.build(arch, policy.definition)
        val filter = program.instructions

        // Verify that there is a check for OPENAT and CONNECT that jumps to RET USER_NOTIF
        val openatNr = Syscall.OPENAT.numberFor(arch)
        val connectNr = Syscall.CONNECT.numberFor(arch)

        var foundOpenatNotify = false
        var foundConnectNotify = false

        for (i in filter.indices) {
            val f = filter[i]
            if (f.code == 0x15.toShort()) { // JEQ
                if (f.k == openatNr) {
                    val targetIdx = i + f.jt + 1
                    val targetInsn = filter[targetIdx]
                    if (targetInsn.code == 0x06.toShort() && targetInsn.k == NativeConstants.SECCOMP_RET_USER_NOTIF) {
                        foundOpenatNotify = true
                    }
                }
                if (f.k == connectNr) {
                    val targetIdx = i + f.jt + 1
                    val targetInsn = filter[targetIdx]
                    if (targetInsn.code == 0x06.toShort() && targetInsn.k == NativeConstants.SECCOMP_RET_USER_NOTIF) {
                        foundConnectNotify = true
                    }
                }
            }
        }

        assertTrue(foundOpenatNotify, "Filter should contain JEQ to RET USER_NOTIF for supervised openat")
        assertTrue(foundConnectNotify, "Filter should contain JEQ to RET USER_NOTIF for supervised connect")
    }

    @ParameterizedTest
    @ValueSource(strings = ["amd64", "aarch64"])
    fun `asymmetric ACT_NOTIFY syscall alias families fail compilation unless profiling`(architecture: String) {
        val targetArch = if (architecture == "amd64") Arch.AMD64 else Arch.AARCH64
        val cases = listOf(
            Syscall.OPENAT,
            Syscall.OPENAT2,
            Syscall.ACCEPT4,
            Syscall.EXECVEAT,
        )
        for (syscall in cases) {
            val policy = ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_ALLOW)
                .addAction(SeccompAction.ACT_NOTIFY, syscall)
                .build()
            val error = assertFailsWith<IllegalArgumentException> { BpfFilter.build(targetArch, policy.definition) }
            assertTrue(error.message.orEmpty().contains("Asymmetric ACT_NOTIFY"), "Expected alias-symmetry failure for $syscall on $architecture: ${error.message}")
            assertTrue(BpfFilter.build(targetArch, policy.definition, profilingMode = true).instructions.isNotEmpty())
        }
    }

    @Test
    fun `symmetric ACT_NOTIFY open family with denied sibling compiles cleanly`() {
        val policy = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .defaultAction(SeccompAction.ACT_ALLOW)
            .addAction(SeccompAction.ACT_NOTIFY, Syscall.OPENAT)
            .addAction(SeccompAction.ACT_ERRNO(NativeConstants.EPERM), Syscall.OPEN)
            .addAction(SeccompAction.ACT_ERRNO(NativeConstants.EPERM), Syscall.OPENAT2)
            .addAction(SeccompAction.ACT_ERRNO(NativeConstants.EPERM), Syscall.CREAT)
            .build()
        assertTrue(BpfFilter.build(Arch.AMD64, policy.definition).instructions.isNotEmpty())
        assertTrue(BpfFilter.build(Arch.AARCH64, policy.definition).instructions.isNotEmpty())
    }
}
