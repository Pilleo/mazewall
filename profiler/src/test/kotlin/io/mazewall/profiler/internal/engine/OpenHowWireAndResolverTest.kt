package io.mazewall.profiler.internal.engine

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.seccomp.SeccompNotification
import io.mazewall.profiler.api.OpenFlagsEvidence
import io.mazewall.profiler.api.PathResolution
import io.mazewall.profiler.api.SyscallEvent
import io.mazewall.profiler.api.SyscallEventState
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.internal.TraceEventDecodeResult
import io.mazewall.profiler.internal.TraceEventDecoder
import io.mazewall.profiler.internal.TraceEventEncoder
import io.mazewall.profiler.internal.decoder.ConnectResolution
import io.mazewall.profiler.internal.decoder.OpenHowFlagDecoder
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull

class OpenHowWireAndResolverTest {
    private val tid = Tid(4242)

    @Test
    fun `OpenHowFlagDecoder parses valid flags and fails closed on invalid or non-zero-extended structs`() {
        val rdOnly = openHowBytes(flags = 0L, size = 24)
        assertEquals(0L, OpenHowFlagDecoder.decodeOpenHowFlags(rdOnly, 24L))

        val wrCreat = openHowBytes(flags = 0x41L, size = 24)
        assertEquals(0x41L, OpenHowFlagDecoder.decodeOpenHowFlags(wrCreat, 24L))

        // Valid zero-padded extended struct (32 bytes)
        val zeroExtended = openHowBytes(flags = 2L, size = 32)
        assertEquals(2L, OpenHowFlagDecoder.decodeOpenHowFlags(zeroExtended, 32L))

        // Non-zero extension byte fails closed
        val dirtyExtended = openHowBytes(flags = 2L, size = 32).apply { this[24] = 1 }
        assertNull(OpenHowFlagDecoder.decodeOpenHowFlags(dirtyExtended, 32L))

        // Truncated struct fails closed
        assertNull(OpenHowFlagDecoder.decodeOpenHowFlags(ByteArray(16), 16L))
        assertNull(OpenHowFlagDecoder.decodeOpenHowFlags(null, 24L))
    }

    @Test
    fun `TraceEventEncoder Version 4 OpenHowWire and ProfilerPreparationProtocol preserve OPENAT2 flags`() {
        val path = "/tmp/openat2-target.txt"
        val args = listOf(-100L, 0x1000L, 0x2000L, 24L, 0L, 0L)
        val original =
            SyscallEvent.fromEvidence<SyscallEventState.Resolved>(
                tid = tid,
                syscallName = "OPENAT2",
                args = args,
                pathResolution = PathResolution.Resolved(listOf(path)),
                connectResolution = ConnectResolution.NotApplicable,
                openHowFlags = 0x41L,
            )

        val encoded = TraceEventEncoder.encode(original)
        val input = DataInputStream(ByteArrayInputStream(encoded))
        assertEquals(tid.value, input.readInt())
        val decoded = assertIs<TraceEventDecodeResult.Event>(TraceEventDecoder.decodeBody(input, tid.value))
        val openEvent = assertIs<TraceEvent.Open>(decoded.event)
        assertEquals(path, openEvent.path)
        assertEquals(0x41L, openEvent.flags)
        assertEquals(OpenFlagsEvidence.Complete(0x41L), openEvent.openFlagsEvidence)

        // Preparation protocol round-trip
        val request =
            ProfilerPreparationProtocol.Request(
                notification = SeccompNotification(id = 99L, pid = tid.value, arch = 0xC000003E.toInt(), nr = 437, args = args.toLongArray()),
                syscallName = "OPENAT2",
            )
        val wireOut = ByteArrayOutputStream()
        ProfilerPreparationProtocol.writeResponse(DataOutputStream(wireOut), request, original)
        val roundTripped = ProfilerPreparationProtocol.readResponse(DataInputStream(ByteArrayInputStream(wireOut.toByteArray())), request)
        assertEquals(0x41L, roundTripped.openHowFlags)
        val rtOpen = assertIs<TraceEvent.Open>(TraceEvent.fromSyscallEvent(roundTripped))
        assertEquals(OpenFlagsEvidence.Complete(0x41L), rtOpen.openFlagsEvidence)
    }

    @Test
    fun `SyscallPathResolver attaches open_how flags for OPENAT2 and degrades cleanly when unreadable`() {
        val openHowSeg = openHowBytes(flags = 0x241L, size = 24)
        val reader =
            object : ProfilerMemoryReader {
                context(arena: NativeArena)
                override fun readString(
                    tid: Tid,
                    remoteAddr: Long,
                    maxLen: Int,
                ): String? = "/tmp/openat2-resolved.txt"

                context(arena: NativeArena)
                override fun readBytes(
                    tid: Tid,
                    remoteAddr: Long,
                    len: Int,
                ): ByteArray? = if (remoteAddr == 0x2000L && len == 24) openHowSeg else null

                context(arena: NativeArena)
                override fun resolveLink(
                    tid: Tid,
                    link: String,
                ): String? = null
            }
        val resolver = SyscallPathResolver(reader, SessionEventLedger())
        NativeArena.ofConfined().use { arena ->
            context(arena) {
                val resolved =
                    resolver.resolve(
                        SyscallEvent<SyscallEventState.Raw>(
                            tid = tid,
                            syscallName = "OPENAT2",
                            args = listOf(-100L, 0x1000L, 0x2000L, 24L, 0L, 0L),
                        ),
                    )
                assertEquals(0x241L, resolved.openHowFlags)
                val openEvent = assertIs<TraceEvent.Open>(TraceEvent.fromSyscallEvent(resolved))
                assertEquals(OpenFlagsEvidence.Complete(0x241L), openEvent.openFlagsEvidence)

                val missing =
                    resolver.resolve(
                        SyscallEvent<SyscallEventState.Raw>(
                            tid = tid,
                            syscallName = "OPENAT2",
                            args = listOf(-100L, 0x1000L, 0x9999L, 24L, 0L, 0L),
                        ),
                    )
                assertNull(missing.openHowFlags)
                val missingEvent = assertIs<TraceEvent.Open>(TraceEvent.fromSyscallEvent(missing))
                assertIs<OpenFlagsEvidence.Incomplete>(missingEvent.openFlagsEvidence)
            }
        }
    }

    @Test
    fun `OpenHowFlagDecoder and ConnectAddressResolver fail closed on read exceptions and invalid bounds`() {
        val throwingIllegalState =
            object : ProfilerMemoryReader {
                context(arena: NativeArena)
                override fun readBytes(
                    tid: Tid,
                    remoteAddr: Long,
                    len: Int,
                ): ByteArray? = throw IllegalStateException("EPERM")
            }
        val throwingContainment =
            object : ProfilerMemoryReader {
                context(arena: NativeArena)
                override fun readBytes(
                    tid: Tid,
                    remoteAddr: Long,
                    len: Int,
                ): ByteArray? =
                    throw io.mazewall.enforcer.api
                    .ContainmentViolationException("denied")
            }

        NativeArena.ofConfined().use { arena ->
            context(arena) {
                assertNull(OpenHowFlagDecoder.readOpenHowFlags(throwingIllegalState, tid, longArrayOf(-100L, 0x1000L, 0x2000L, 24L)))
                assertNull(OpenHowFlagDecoder.readOpenHowFlags(throwingContainment, tid, longArrayOf(-100L, 0x1000L, 0x2000L, 24L)))
                assertNull(OpenHowFlagDecoder.readOpenHowFlags(throwingIllegalState, tid, longArrayOf(-100L, 0x1000L, 0L, 24L)))
                assertNull(OpenHowFlagDecoder.readOpenHowFlags(throwingIllegalState, tid, longArrayOf(-100L, 0x1000L, 0x2000L, 16L)))
                assertNull(OpenHowFlagDecoder.readOpenHowFlags(throwingIllegalState, tid, longArrayOf(-100L, 0x1000L, 0x2000L, 8192L)))

                val connectFailure =
                    ConnectAddressResolver(throwingContainment).resolveSockaddr(
                        tid,
                        longArrayOf(3L, 0x2000L, 16L),
                        "CONNECT",
                    )
                val failed = assertIs<ConnectResolution.Failed>(connectFailure)
                assertEquals(ConnectResolution.Reason.MEMORY_READ_FAILED, failed.reason)
            }
        }
    }

    private fun openHowBytes(
        flags: Long,
        size: Int,
    ): ByteArray {
        val bytes = ByteArray(size)
        ByteBuffer.wrap(bytes).order(ByteOrder.nativeOrder()).putLong(Layouts.OPEN_HOW_FLAGS_OFFSET.toInt(), flags)
        return bytes
    }
}
