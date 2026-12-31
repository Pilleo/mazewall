package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.internal.execution.HelperBinding
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.platform.lifecycle.Pid
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import org.junit.jupiter.params.provider.MethodSource
import java.util.ArrayDeque
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * Deterministic in-memory [HelperFrameTransport] and [ConfinedHelperProtocol] fault-mode matrix.
 * Exercises wire framing, header bounds, canonical round-tripping, and malformed frame rejections
 * without spawning live child JVMs or mutating raw FFM `msghdr`/`iovec`/`cmsghdr` byte offsets.
 */
internal class ConfinedHelperProtocolFaultMatrixTest {
    private class InMemoryHelperFrameTransport : HelperFrameTransport {
        private val queue = ArrayDeque<ByteArray>()

        override fun sendFrame(
            frame: ConfinedHelperProtocol.Frame,
            deadline: ConfinedDeadline,
        ) {
            queue.addLast(ConfinedHelperProtocol.encode(frame))
        }

        fun enqueueRaw(bytes: ByteArray) {
            queue.addLast(bytes)
        }

        override fun receiveFrame(deadline: ConfinedDeadline): HelperFrameTransport.ReceivedFrame {
            val raw = queue.removeFirst()
            val header = ConfinedHelperProtocol.header(raw.copyOfRange(0, minOf(raw.size, ConfinedHelperProtocol.HEADER_BYTES)))
            val frame = ConfinedHelperProtocol.decode(raw)
            return HelperFrameTransport.ReceivedFrame(frame, header.deadline)
        }
    }

    enum class WireFaultMode {
        ShortHeader,
        UnsupportedVersion,
        UnknownTag,
        PayloadTooShort,
        PayloadTooLong,
        TrailingByte,
        CorruptManifestDigest,
        ZeroRequestId,
        BadControlLength,
        BadRootLength,
        BadResultLength,
        BadErrnoZeroDenied,
        BadErrnoOverMax,
        BadRetiredPid,
    }

    @ParameterizedTest(name = "protocol rejects wire fault {0}")
    @EnumSource(WireFaultMode::class)
    fun `transport rejects malformed confined frames deterministically`(mode: WireFaultMode) {
        val transport = InMemoryHelperFrameTransport()
        val deadline = ConfinedDeadline(1_000_000L)
        val validControl = ConfinedHelperProtocol.encode(
            ConfinedHelperProtocol.Frame.Control(ConfinedHelperProtocol.ControlTag.Ready, binding, deadline),
        )
        val validRead = ConfinedHelperProtocol.encode(
            ConfinedHelperProtocol.Frame.Read(
                ConfinedReadRequest(binding, 1L, HelperPurpose.Application, 0, "app/data"),
                deadline,
            ),
        )
        val malformed = when (mode) {
            WireFaultMode.ShortHeader -> validControl.copyOfRange(0, ConfinedHelperProtocol.HEADER_BYTES - 1)
            WireFaultMode.UnsupportedVersion -> validControl.copyOf().also { it[2] = 2 }
            WireFaultMode.UnknownTag -> validControl.copyOf().also { it[0] = 0x7f }
            WireFaultMode.PayloadTooShort -> validControl.copyOfRange(0, validControl.size - 1)
            WireFaultMode.PayloadTooLong -> validControl.copyOf().also {
                it[3] = 0
                it[4] = 0
                it[5] = 0x01
                it[6] = 0x00
            }
            WireFaultMode.TrailingByte -> validControl + byteArrayOf(0x00)
            WireFaultMode.CorruptManifestDigest -> {
                val setup = ConfinedHelperProtocol.encode(ConfinedHelperProtocol.Frame.Setup(manifest, deadline))
                setup.copyOf().also { it[ConfinedHelperProtocol.HEADER_BYTES + 85] = (it[ConfinedHelperProtocol.HEADER_BYTES + 85].toInt() xor 0xff).toByte() }
            }
            WireFaultMode.ZeroRequestId -> validRead.copyOf().also {
                for (i in 0 until 8) it[ConfinedHelperProtocol.HEADER_BYTES + 116 + i] = 0
            }
            WireFaultMode.BadControlLength -> validControl.copyOf().also { it[6] = 117 }
            WireFaultMode.BadRootLength ->
                ConfinedHelperProtocol
                .encode(ConfinedHelperProtocol.Frame.Root(ConfinedHelperProtocol.RootTag.Offer, binding, 0, deadline))
                .also { it[6] = 117 }
            WireFaultMode.BadResultLength ->
                ConfinedHelperProtocol
                .encode(ConfinedHelperProtocol.Frame.Result(ConfinedHelperProtocol.ResultTag.Opened, binding, 1L, deadline))
                .also { it[6] = 123 }
            WireFaultMode.BadErrnoZeroDenied ->
                ConfinedHelperProtocol
                .encode(ConfinedHelperProtocol.Frame.Denied(binding, 1L, 13, deadline))
                .also {
                    for (i in 0 until 4) it[ConfinedHelperProtocol.HEADER_BYTES + 124 + i] = 0
                }
            WireFaultMode.BadErrnoOverMax ->
                ConfinedHelperProtocol
                .encode(ConfinedHelperProtocol.Frame.Denied(binding, 1L, 13, deadline))
                .also {
                    it[ConfinedHelperProtocol.HEADER_BYTES + 126] = 0x10
                    it[ConfinedHelperProtocol.HEADER_BYTES + 127] = 0x00
                }
            WireFaultMode.BadRetiredPid ->
                ConfinedHelperProtocol
                .encode(ConfinedHelperProtocol.Frame.Retired(binding, StopReason.Normal, Pid(10), 100L, deadline))
                .also {
                    for (i in 0 until 4) it[ConfinedHelperProtocol.HEADER_BYTES + 117 + i] = 0
                }
        }
        transport.enqueueRaw(malformed)
        assertFailsWith<IllegalArgumentException> {
            transport.receiveFrame(deadline)
        }
    }

    @ParameterizedTest(name = "round-trip frame {0}")
    @MethodSource("allFrameTypes")
    fun `transport round-trips every confined frame variant canonically`(frame: ConfinedHelperProtocol.Frame) {
        val transport = InMemoryHelperFrameTransport()
        transport.sendFrame(frame, frame.deadline)
        val received = transport.receiveFrame(frame.deadline)
        assertEquals(frame.deadline, received.deadline)
        assertEquals(ConfinedHelperProtocol.encode(frame).toList(), ConfinedHelperProtocol.encode(received.frame).toList())
    }

    @Test
    fun `ancestry parser rejects noncanonical or pending child time namespace`() {
        val badTimeNs = sampleAncestry.replace("timeChildNs=(dev=1,ino=4)", "timeChildNs=(dev=1,ino=5)")
        assertFailsWith<IllegalArgumentException> { HelperAncestry.parse(badTimeNs) }
        val unsortedGroups = sampleAncestry.replace("groups=1,2", "groups=2,1")
        assertFailsWith<IllegalArgumentException> { HelperAncestry.parse(unsortedGroups) }
        assertFailsWith<IllegalArgumentException> { HelperAncestry.parse(sampleAncestry.dropLast(1)) }
    }

    companion object {
        private val zeroDigest = "0".repeat(64)
        private val oneDigest = "1".repeat(64)
        private val sampleAncestry = buildString {
            append("uid=1000,1000,1000,1000\n")
            append("gid=1000,1000,1000,1000\n")
            append("groups=1,2\n")
            append("capInh=0000000000000000\n")
            append("capPrm=0000000000000000\n")
            append("capEff=0000000000000000\n")
            append("capBnd=0000000000000000\n")
            append("capAmb=0000000000000000\n")
            append("pidNs=(dev=1,ino=1)\n")
            append("mountNs=(dev=1,ino=2)\n")
            append("userNs=(dev=1,ino=3)\n")
            append("timeNs=(dev=1,ino=4)\n")
            append("timeChildNs=(dev=1,ino=4)\n")
            append("monotonicOffsetSec=0\n")
            append("monotonicOffsetNsec=0\n")
            append("uidMap=$zeroDigest\n")
            append("gidMap=$zeroDigest\n")
            append("rootKey=(dev=2,ino=10)\n")
            append("mountViewDigest=$zeroDigest\n")
            append("noNewPrivs=1\n")
            append("seccomp=2\n")
            append("seccompFilters=1\n")
            append("lineage=daemon-sealed-v1\n")
        }

        private val owner = HelperBinding(Pid(100), 500L, 1L, oneDigest, oneDigest)
        private val manifest = ConfinedManifest.create(
            owner,
            HelperAncestry.parse(sampleAncestry),
            listOf(
                HelperCapability(0, HelperPurpose.Application, HelperDescriptorIdentity("(dev=2,ino=11)", 1, HelperObjectKind.Directory), zeroDigest),
                HelperCapability(1, HelperPurpose.RuntimeSupport, HelperDescriptorIdentity("(dev=2,ino=12)", 1, HelperObjectKind.Regular), oneDigest),
            ),
        )
        private val binding = manifest.binding
        private val deadline = ConfinedDeadline(5_000_000_000L)

        @JvmStatic
        fun allFrameTypes(): Stream<ConfinedHelperProtocol.Frame> =
            Stream.of(
                ConfinedHelperProtocol.Frame.Setup(manifest, deadline),
                ConfinedHelperProtocol.Frame.Control(ConfinedHelperProtocol.ControlTag.SetupAccepted, binding, deadline),
                ConfinedHelperProtocol.Frame.Control(ConfinedHelperProtocol.ControlTag.Ready, binding, deadline),
                ConfinedHelperProtocol.Frame.Control(ConfinedHelperProtocol.ControlTag.Retire, binding, deadline),
                ConfinedHelperProtocol.Frame.Root(ConfinedHelperProtocol.RootTag.Offer, binding, 0, deadline),
                ConfinedHelperProtocol.Frame.Root(ConfinedHelperProtocol.RootTag.Complete, binding, 2, deadline),
                ConfinedHelperProtocol.Frame.Read(ConfinedReadRequest(binding, 7L, HelperPurpose.Application, 0, "dir/file.txt"), deadline),
                ConfinedHelperProtocol.Frame.Result(ConfinedHelperProtocol.ResultTag.Opened, binding, 7L, deadline),
                ConfinedHelperProtocol.Frame.Denied(binding, 7L, 13, deadline),
                ConfinedHelperProtocol.Frame.Rejected(binding, ConfinedRejectReason.Ancestry, 1, deadline),
                ConfinedHelperProtocol.Frame.Stop(ConfinedHelperProtocol.StopTag.Stop, binding, StopReason.Cancel, deadline),
                ConfinedHelperProtocol.Frame.Retired(binding, StopReason.Normal, Pid(200), 999L, deadline),
            )
    }
}
