package io.mazewall.platform.lifecycle

import io.mazewall.*
import io.mazewall.enforcer.api.*
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

internal class SyscallNumberResolverTest {
    companion object {
        @JvmStatic
        fun representativeMappings(): Stream<Arguments> =
            Stream.of(
                Arguments.of("filesystem openat", Syscall.OPENAT, Arch.AMD64, 257),
                Arguments.of("filesystem openat", Syscall.OPENAT, Arch.AARCH64, 56),
                Arguments.of("network connect", Syscall.CONNECT, Arch.AMD64, 42),
                Arguments.of("network connect", Syscall.CONNECT, Arch.AARCH64, 203),
                Arguments.of("process clone", Syscall.CLONE, Arch.AMD64, 56),
                Arguments.of("process clone", Syscall.CLONE, Arch.AARCH64, 220),
                Arguments.of("network getsockname", Syscall.GETSOCKNAME, Arch.AMD64, 51),
                Arguments.of("network getpeername", Syscall.GETPEERNAME, Arch.AMD64, 52),
                Arguments.of("unsupported open", Syscall.OPEN, Arch.AARCH64, -1),
                Arguments.of("unsupported fork", Syscall.FORK, Arch.AARCH64, -1),
                Arguments.of("signal kill", Syscall.KILL, Arch.AMD64, 62),
                Arguments.of("signal kill", Syscall.KILL, Arch.AARCH64, 129),
                Arguments.of("pidfd_send_signal", Syscall.PIDFD_SEND_SIGNAL, Arch.AMD64, 424),
                Arguments.of("pidfd_send_signal", Syscall.PIDFD_SEND_SIGNAL, Arch.AARCH64, 424),
                Arguments.of("prlimit64", Syscall.PRLIMIT64, Arch.AMD64, 302),
                Arguments.of("prlimit64", Syscall.PRLIMIT64, Arch.AARCH64, 261),
                Arguments.of("socketpair", Syscall.SOCKETPAIR, Arch.AMD64, 53),
                Arguments.of("socketpair", Syscall.SOCKETPAIR, Arch.AARCH64, 199),
                Arguments.of("perf_event_open", Syscall.PERF_EVENT_OPEN, Arch.AMD64, 298),
                Arguments.of("perf_event_open", Syscall.PERF_EVENT_OPEN, Arch.AARCH64, 241),
                Arguments.of("setpgid", Syscall.SETPGID, Arch.AMD64, 109),
                Arguments.of("setpgid", Syscall.SETPGID, Arch.AARCH64, 154),
            )
    }

    @ParameterizedTest(name = "{0} is {3} on {2}")
    @MethodSource("representativeMappings")
    fun `resolves documented architecture numbers`(
        description: String,
        syscall: Syscall,
        arch: Arch,
        expected: Int,
    ) {
        assertEquals(expected, SyscallNumberResolver.numberFor(syscall, arch), description)
        assertEquals(expected, syscall.numberFor(arch), description)
    }
}
