package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

class SupervisorSyscallResolverTest {
    @Test
    fun `unknown syscall number is not resolved as open`() {
        val resolution = SupervisorSyscallResolver.resolve(Int.MAX_VALUE, Arch.AMD64)

        assertIs<SupervisorSyscallResolution.Unknown>(resolution)
    }

    @Test
    fun `known architecture syscall retains its semantic identity`() {
        val resolution = SupervisorSyscallResolver.resolve(Syscall.OPENAT.numberFor(Arch.AMD64), Arch.AMD64)

        assertEquals(Syscall.OPENAT, assertIs<SupervisorSyscallResolution.Known>(resolution).syscall)
    }
}
