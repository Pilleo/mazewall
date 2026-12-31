package dev.mazewall.platform.seccomp

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.SyscallNumber
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

internal class SupervisedKindTest {
    companion object {
        @JvmStatic
        fun syscallClassifications(): Stream<Arguments> =
            Stream.of(
            // AMD64 (all legacy and modern syscalls exist)
            Arguments.of(Arch.AMD64[Syscall.OPEN], Arch.AMD64, SupervisedKind.Open),
            Arguments.of(Arch.AMD64[Syscall.OPENAT], Arch.AMD64, SupervisedKind.Open),
            Arguments.of(Arch.AMD64[Syscall.OPENAT2], Arch.AMD64, SupervisedKind.Open),
            Arguments.of(Arch.AMD64[Syscall.CONNECT], Arch.AMD64, SupervisedKind.Connect),
            Arguments.of(Arch.AMD64[Syscall.ACCEPT], Arch.AMD64, SupervisedKind.Accept),
            Arguments.of(Arch.AMD64[Syscall.ACCEPT4], Arch.AMD64, SupervisedKind.Accept),
            Arguments.of(Arch.AMD64[Syscall.EXECVE], Arch.AMD64, SupervisedKind.Exec),
            Arguments.of(Arch.AMD64[Syscall.EXECVEAT], Arch.AMD64, SupervisedKind.Exec),
            Arguments.of(Arch.AMD64[Syscall.FORK], Arch.AMD64, SupervisedKind.Spawn),
            Arguments.of(Arch.AMD64[Syscall.VFORK], Arch.AMD64, SupervisedKind.Spawn),
            Arguments.of(Arch.AMD64[Syscall.CLONE], Arch.AMD64, SupervisedKind.Spawn),
            Arguments.of(999_999, Arch.AMD64, SupervisedKind.Unknown),
            Arguments.of(-1, Arch.AMD64, SupervisedKind.Unknown),
            // AARCH64 (modern-only: open/fork/vfork are unsupported and mapped to -1)
            Arguments.of(Arch.AARCH64[Syscall.OPEN], Arch.AARCH64, SupervisedKind.Unknown), // -1
            Arguments.of(Arch.AARCH64[Syscall.OPENAT], Arch.AARCH64, SupervisedKind.Open),
            Arguments.of(Arch.AARCH64[Syscall.OPENAT2], Arch.AARCH64, SupervisedKind.Open),
            Arguments.of(Arch.AARCH64[Syscall.CONNECT], Arch.AARCH64, SupervisedKind.Connect),
            Arguments.of(Arch.AARCH64[Syscall.ACCEPT], Arch.AARCH64, SupervisedKind.Accept),
            Arguments.of(Arch.AARCH64[Syscall.ACCEPT4], Arch.AARCH64, SupervisedKind.Accept),
            Arguments.of(Arch.AARCH64[Syscall.EXECVE], Arch.AARCH64, SupervisedKind.Exec),
            Arguments.of(Arch.AARCH64[Syscall.EXECVEAT], Arch.AARCH64, SupervisedKind.Exec),
            Arguments.of(Arch.AARCH64[Syscall.FORK], Arch.AARCH64, SupervisedKind.Unknown), // -1
            Arguments.of(Arch.AARCH64[Syscall.VFORK], Arch.AARCH64, SupervisedKind.Unknown), // -1
            Arguments.of(Arch.AARCH64[Syscall.CLONE], Arch.AARCH64, SupervisedKind.Spawn),
            Arguments.of(999_999, Arch.AARCH64, SupervisedKind.Unknown),
            Arguments.of(-1, Arch.AARCH64, SupervisedKind.Unknown),
        )
    }

    @ParameterizedTest(name = "Syscall {0} on {1} -> {2}")
    @MethodSource("syscallClassifications")
    fun `verify SupervisedKind classification`(
        nr: Int,
        arch: Arch,
        expectedKind: SupervisedKind,
    ) {
        assertEquals(
            expectedKind,
            SupervisedKind.classify(
                SyscallNumber(nr),
                arch,
            ),
        )
    }
}
