package dev.mazewall.profiler.compiler

import dev.mazewall.platform.syscall.Arch
import dev.mazewall.profiler.api.NetworkEndpoint
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

class OpenFlagsAndEndpointClassifierTest {
    @ParameterizedTest
    @MethodSource("arches")
    fun `LinuxOpenFlags resolves arch-dependent masks and classifies access modes`(arch: Arch) {
        val bits = LinuxOpenFlags.archBits(arch)
        assertEquals(0x400000L or bits.directory, LinuxOpenFlags.tmpfileMask(arch))
        assertEquals(bits.direct, LinuxOpenFlags.flagValue("O_DIRECT", arch))
        assertEquals(bits.largefile, LinuxOpenFlags.flagValue("O_LARGEFILE", arch))
        assertEquals(bits.directory, LinuxOpenFlags.flagValue("O_DIRECTORY", arch))
        assertEquals(bits.nofollow, LinuxOpenFlags.flagValue("O_NOFOLLOW", arch))
        assertEquals(0x400000L or bits.directory, LinuxOpenFlags.flagValue("O_TMPFILE", arch))
        assertNull(LinuxOpenFlags.flagValue("O_UNKNOWN_FLAG", arch))

        val oPath = requireNotNull(LinuxOpenFlags.flagValue("O_PATH", arch))
        val oWrOnly = requireNotNull(LinuxOpenFlags.flagValue("O_WRONLY", arch))
        val oRdOnly = requireNotNull(LinuxOpenFlags.flagValue("O_RDONLY", arch))
        assertTrue(LinuxOpenFlags.isPathOnly(oPath))
        assertEquals(OpenAccessMode.PATH_ONLY, LinuxOpenFlags.classifyMode(oPath or oWrOnly, arch))
        assertEquals(OpenAccessMode.WRITE, LinuxOpenFlags.classifyMode(oWrOnly, arch))
        assertEquals(OpenAccessMode.WRITE, LinuxOpenFlags.classifyMode(LinuxOpenFlags.tmpfileMask(arch), arch))
        assertEquals(OpenAccessMode.READ, LinuxOpenFlags.classifyMode(oRdOnly, arch))
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `OpenFlagsDecoder prioritizes multi-bit flags and flags unknown bits`(arch: Arch) {
        val oSync = requireNotNull(LinuxOpenFlags.flagValue("O_SYNC", arch))
        val oTmpfile = requireNotNull(LinuxOpenFlags.flagValue("O_TMPFILE", arch))
        val decoded = OpenFlagsDecoder.decode(oSync or oTmpfile, arch)
        assertFalse(decoded.hasUnknownBits)
        assertTrue("O_RDONLY" in decoded.symbols)
        assertTrue("O_SYNC" in decoded.symbols)
        assertTrue("O_TMPFILE" in decoded.symbols)
        assertFalse("O_DSYNC" in decoded.symbols)
        assertFalse("O_DIRECTORY" in decoded.symbols)

        val invalidAccMode = OpenFlagsDecoder.decode(3L, arch)
        assertTrue(invalidAccMode.hasUnknownBits)

        val unknownHighBit = OpenFlagsDecoder.decode(1L shl 40, arch)
        assertTrue(unknownHighBit.hasUnknownBits)
        assertEquals(listOf("O_RDONLY"), unknownHighBit.symbols)
    }

    @ParameterizedTest
    @MethodSource("endpointCases")
    internal fun `EndpointClassifier classifies local and prefixed inet endpoints`(
        endpoint: NetworkEndpoint,
        expectedLocal: Boolean,
        expected: ClassifiedEndpoint,
    ) {
        assertEquals(expectedLocal, EndpointClassifier.isLocalHost(endpoint.host))
        assertEquals(expected, EndpointClassifier.classify(endpoint))
    }

    @Test
    fun `EndpointClassifier stripProtocolPrefix and tag preserve local endpoints`() {
        assertEquals(ExplicitTransportProtocol.UDP to "8.8.8.8", EndpointClassifier.stripProtocolPrefix("udp:8.8.8.8"))
        assertEquals(null to "8.8.8.8", EndpointClassifier.stripProtocolPrefix("8.8.8.8"))

        val unix = NetworkEndpoint("unix:/tmp/sock", null)
        assertEquals(unix, EndpointClassifier.tag(unix, ExplicitTransportProtocol.UDP))
        assertEquals(
            NetworkEndpoint("sctp:10.0.0.1", 9000),
            EndpointClassifier.tag(NetworkEndpoint("10.0.0.1", 9000), ExplicitTransportProtocol.SCTP),
        )
    }

    companion object {
        @JvmStatic
        fun arches(): Stream<Arch> = Stream.of(Arch.AMD64, Arch.AARCH64)

        @JvmStatic
        fun endpointCases(): Stream<Arguments> =
            Stream.of(
                Arguments.of(NetworkEndpoint("unix:/var/run/app.sock", null), true, ClassifiedEndpoint.UnixPath("/var/run/app.sock")),
                Arguments.of(NetworkEndpoint("unix-abstract:svc", null), true, ClassifiedEndpoint.UnixAbstract("svc")),
                Arguments.of(NetworkEndpoint("netlink:route", null), true, ClassifiedEndpoint.Netlink("route")),
                Arguments.of(NetworkEndpoint("127.0.0.1", 8080), false, ClassifiedEndpoint.Inet("127.0.0.1", 8080, null)),
                Arguments.of(NetworkEndpoint("udp:127.0.0.53", 53), false, ClassifiedEndpoint.Inet("127.0.0.53", 53, ExplicitTransportProtocol.UDP)),
                Arguments.of(NetworkEndpoint("sctp:10.0.0.2", 9000), false, ClassifiedEndpoint.Inet("10.0.0.2", 9000, ExplicitTransportProtocol.SCTP)),
                Arguments.of(NetworkEndpoint("raw:10.0.0.3", null), false, ClassifiedEndpoint.Inet("10.0.0.3", null, ExplicitTransportProtocol.RAW)),
            )
    }
}
