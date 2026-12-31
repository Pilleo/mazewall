package dev.mazewall.portal.worker

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.portal.Capability
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class PortalNativeIsolateDispatchTest {
    @Test
    fun `loadAvailable returns first available provider and null when none available`() {
        val unavailable = fakeExecutor(available = false)
        val available = fakeExecutor(available = true)

        assertNull(PortalNativeIsolateDispatch.loadAvailable { emptyList() })
        assertNull(PortalNativeIsolateDispatch.loadAvailable { listOf(unavailable) })
        assertSame(available, PortalNativeIsolateDispatch.loadAvailable { listOf(unavailable, available) })
        assertNotNull(PortalNativeIsolateDispatch.requireAvailable { listOf(available) })
        assertFailsWith<IllegalStateException> {
            PortalNativeIsolateDispatch.requireAvailable { emptyList() }
        }
        assertFailsWith<IllegalStateException> {
            PortalNativeIsolateDispatch.requireAvailable { listOf(unavailable) }
        }
        assertTrue(PortalNativeIsolateDispatch.loadServiceProviders().isEmpty())
        assertFailsWith<IllegalStateException> {
            PortalNativeWorkerMain.validateConfig(PortalNativeWorkerMain.NativeWorkerConfig(inheritedFd = 3, isolatePerCall = true))
        }
    }

    @Test
    fun `dispatch handles Success oversized Success GuestFailure and Unsupported`() {
        val echo = "isolate-ok".toByteArray(Charsets.UTF_8)
        val successDispatch =
            PortalNativeIsolateDispatch(
                fakeExecutor(available = true) { _, _, _, _ -> NativeIsolateOutcome.Success(echo) },
            )
        assertContentEquals(
            echo,
            successDispatch.dispatch(PortalMethod.Echo, echo, emptyList(), maxResponseBytes = 64),
        )
        assertFailsWith<IllegalStateException> {
            successDispatch.dispatch(PortalMethod.Echo, echo, emptyList(), maxResponseBytes = 4)
        }

        val failureDispatch =
            PortalNativeIsolateDispatch(
                fakeExecutor(available = true) { _, _, _, _ -> NativeIsolateOutcome.GuestFailure("boom") },
            )
        val failure =
            assertFailsWith<IllegalStateException> {
                failureDispatch.dispatch(PortalMethod.Echo, echo, emptyList(), maxResponseBytes = 64)
            }
        assertEquals("boom", failure.message)

        val unsupportedDispatch =
            PortalNativeIsolateDispatch(
                fakeExecutor(available = true) { _, _, _, _ -> NativeIsolateOutcome.Unsupported("nope") },
            )
        val unsupported =
            assertFailsWith<UnsupportedOperationException> {
                unsupportedDispatch.dispatch(PortalMethod.Echo, echo, emptyList(), maxResponseBytes = 64)
            }
        assertEquals("nope", unsupported.message)
    }

    @Test
    fun `dispatch borrows all capability file descriptors across execute`() {
        val engine = LinuxNative.snapshot()
        val fd =
            NativeArena.ofConfined().use { arena ->
                engine.fileSystem
                    .open(arena.allocateFrom("/dev/null"), OpenFlags(NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC))
                    .getFdOrThrow("open /dev/null", FileDescriptorRole.Granted)
            }
        val cap = Capability.readFd(fd)
        var capturedFds: IntArray? = null
        var capturedWire = -1
        var capturedMax = -1
        cap.use {
            val dispatch =
                PortalNativeIsolateDispatch(
                    fakeExecutor(available = true) { wire, payload, rawFds, maxResp ->
                        capturedWire = wire
                        capturedFds = rawFds.copyOf()
                        capturedMax = maxResp
                        NativeIsolateOutcome.Success(payload)
                    },
                )
            val reply = dispatch.dispatch(PortalMethod.Checksum, byteArrayOf(7), listOf(cap), maxResponseBytes = 128)
            assertContentEquals(byteArrayOf(7), reply)
        }
        assertEquals(PortalMethod.Checksum.wire, capturedWire)
        assertEquals(128, capturedMax)
        assertEquals(1, capturedFds?.size)
        assertTrue((capturedFds?.first() ?: -1) >= 0)
    }

    @Test
    fun `PortalNativeWorkerMain validateConfig and createDispatcher route through isolateDispatch`() {
        val config = PortalNativeWorkerMain.NativeWorkerConfig(inheritedFd = 3, isolatePerCall = true)
        val dispatch =
            PortalNativeWorkerMain.validateConfig(config) {
                listOf(
                    fakeExecutor(available = true) { wire, payload, _, _ ->
                        NativeIsolateOutcome.Success("wire=$wire,len=${payload.size}".toByteArray(Charsets.UTF_8))
                    },
                )
            }
        assertNotNull(dispatch)
        val dispatcher = PortalNativeWorkerMain.createDispatcher(PortalFrame.MAX_PAYLOAD, LinuxNative.snapshot(), dispatch)
        val reply = dispatcher.dispatch(PortalMethod.Echo, byteArrayOf(1, 2, 3), emptyList())
        assertEquals("wire=1,len=3", reply.toString(Charsets.UTF_8))
    }

    @Test
    fun `isolate-per-call fails closed on UnknownMethod for Generated RPC without falling back to outer dispatcher`() {
        var outerFallbackInvoked = false
        val isolateDispatch =
            PortalNativeIsolateDispatch(
                fakeExecutor(available = true) { wire, _, _, _ ->
                    NativeIsolateOutcome.UnknownMethod(wire)
                },
            )
        val outerDispatcher =
            PortalNativeWorker.adaptDispatcher { _, _, _ ->
                outerFallbackInvoked = true
                byteArrayOf(42)
            }
        val dispatcher =
            PortalNativeWorkerMain.createDispatcher(
                maxResponseBytes = PortalFrame.MAX_PAYLOAD,
                engine = LinuxNative.snapshot(),
                isolateDispatch = isolateDispatch,
                extraBuiltinDispatch = outerDispatcher,
            )

        val failure =
            assertFailsWith<UnsupportedOperationException> {
                dispatcher.dispatch(PortalMethod.Generated(4_321), ByteArray(0), emptyList())
            }
        assertTrue(
            failure.message.orEmpty().contains("--isolate-per-call"),
            "Expected --isolate-per-call diagnostic, got: ${failure.message}",
        )
        assertTrue(
            failure.message.orEmpty().contains("4321"),
            "Expected generated method ID in diagnostic, got: ${failure.message}",
        )
        assertTrue(
            failure.message.orEmpty().contains("NativeIsolateExecutor"),
            "Expected NativeIsolateExecutor guidance in diagnostic, got: ${failure.message}",
        )
        assertEquals(false, outerFallbackInvoked, "Outer-isolate PortalNativeDispatcher must never run under --isolate-per-call")
    }

    private fun fakeExecutor(
        available: Boolean,
        handler: (Int, ByteArray, IntArray, Int) -> NativeIsolateOutcome = { _, payload, _, _ ->
            NativeIsolateOutcome.Success(payload)
        },
    ): NativeIsolateExecutor =
        object : NativeIsolateExecutor {
            override fun isAvailable(): Boolean = available

            override fun execute(
                methodWire: Int,
                payload: ByteArray,
                rawFds: IntArray,
                maxResponseBytes: Int,
            ): NativeIsolateOutcome = handler(methodWire, payload, rawFds, maxResponseBytes)
        }
}
