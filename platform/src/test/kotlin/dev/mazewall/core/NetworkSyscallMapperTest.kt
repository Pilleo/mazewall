package dev.mazewall.platform.lifecycle

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

internal class NetworkSyscallMapperTest {
    companion object {
        @JvmStatic
        fun networkMappings(): Stream<Arguments> =
            Stream.of(
                Arguments.of("connect", Syscall.CONNECT, Arch.AMD64[Syscall.CONNECT], Arch.AARCH64[Syscall.CONNECT]),
                Arguments.of("bind", Syscall.BIND, Arch.AMD64[Syscall.BIND], Arch.AARCH64[Syscall.BIND]),
                Arguments.of("listen", Syscall.LISTEN, Arch.AMD64[Syscall.LISTEN], Arch.AARCH64[Syscall.LISTEN]),
                Arguments.of("accept", Syscall.ACCEPT, Arch.AMD64[Syscall.ACCEPT], Arch.AARCH64[Syscall.ACCEPT]),
                Arguments.of("accept4", Syscall.ACCEPT4, Arch.AMD64[Syscall.ACCEPT4], Arch.AARCH64[Syscall.ACCEPT4]),
                Arguments.of("sendto", Syscall.SENDTO, Arch.AMD64[Syscall.SENDTO], Arch.AARCH64[Syscall.SENDTO]),
                Arguments.of("sendmsg", Syscall.SENDMSG, Arch.AMD64[Syscall.SENDMSG], Arch.AARCH64[Syscall.SENDMSG]),
                Arguments.of("sendmmsg", Syscall.SENDMMSG, Arch.AMD64[Syscall.SENDMMSG], Arch.AARCH64[Syscall.SENDMMSG]),
                Arguments.of("recvfrom", Syscall.RECVFROM, Arch.AMD64[Syscall.RECVFROM], Arch.AARCH64[Syscall.RECVFROM]),
                Arguments.of("recvmmsg", Syscall.RECVMMSG, Arch.AMD64[Syscall.RECVMMSG], Arch.AARCH64[Syscall.RECVMMSG]),
                Arguments.of("socket", Syscall.SOCKET, Arch.AMD64[Syscall.SOCKET], Arch.AARCH64[Syscall.SOCKET]),
                Arguments.of("getsockopt", Syscall.GETSOCKOPT, Arch.AMD64[Syscall.GETSOCKOPT], Arch.AARCH64[Syscall.GETSOCKOPT]),
                Arguments.of("setsockopt", Syscall.SETSOCKOPT, Arch.AMD64[Syscall.SETSOCKOPT], Arch.AARCH64[Syscall.SETSOCKOPT]),
                Arguments.of("getsockname", Syscall.GETSOCKNAME, Arch.AMD64[Syscall.GETSOCKNAME], Arch.AARCH64[Syscall.GETSOCKNAME]),
                Arguments.of("getpeername", Syscall.GETPEERNAME, Arch.AMD64[Syscall.GETPEERNAME], Arch.AARCH64[Syscall.GETPEERNAME]),
            )
    }

    @ParameterizedTest(name = "{0} maps on AMD64 and AARCH64")
    @MethodSource("networkMappings")
    fun `network syscall mapping preserves architecture number`(
        name: String,
        syscall: Syscall,
        expectedAmd64: Int,
        expectedAarch64: Int,
    ) {
        assertEquals(expectedAmd64, syscall.numberFor(Arch.AMD64), name)
        assertEquals(expectedAarch64, syscall.numberFor(Arch.AARCH64), name)
    }
}
