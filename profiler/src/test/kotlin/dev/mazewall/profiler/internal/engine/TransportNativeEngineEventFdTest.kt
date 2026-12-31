package dev.mazewall.profiler.internal.engine

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.seccomp.daemon.EventFdCompletionWakeup
import dev.mazewall.profiler.ffi.RealProfilerTransport
import dev.mazewall.profiler.ffi.TransportNativeEngine
import kotlin.test.Test
import kotlin.test.assertEquals

class TransportNativeEngineEventFdTest {
    @Test
    fun `profiler transport bridge preserves eventfd signal and drain`() {
        val bridge = TransportNativeEngine(RealProfilerTransport, LinuxNative)
        EventFdCompletionWakeup.create(bridge).retireAfter { wakeup ->
            NativeArena.ofConfined().use { arena ->
                val pollFd = PollFdSegment.of(arena.allocate(Layouts.POLLFD))
                pollFd.setFd(wakeup.pollFd)
                pollFd.setEvents(NativeConstants.POLLIN)

                wakeup.signal()
                assertEquals(1L, bridge.raw.poll(pollFd.managed, 1L, 0).getOrThrow("poll signalled bridged eventfd"))
                wakeup.drain()
                pollFd.setRevents(0)
                assertEquals(0L, bridge.raw.poll(pollFd.managed, 1L, 0).getOrThrow("poll drained bridged eventfd"))
            }
        }
    }
}
