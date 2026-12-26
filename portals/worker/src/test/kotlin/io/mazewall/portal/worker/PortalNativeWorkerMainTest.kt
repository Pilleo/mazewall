package io.mazewall.portal.worker

import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Path
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PortalNativeWorkerMainTest {
    @Test
    fun `parseArgs parses minimal required arguments with defaults`() {
        val config = PortalNativeWorkerMain.parseArgs(arrayOf("--inherited-fd", "3"))
        assertEquals(3, config.inheritedFd)
        assertEquals(PortalFrame.MAX_PAYLOAD, config.maxRequestBytes)
        assertEquals(PortalFrame.MAX_PAYLOAD, config.maxResponseBytes)
        assertEquals(PortalFrame.MAX_FDS, config.maxCapabilities)
        assertEquals(PortalNativeWorkerMain.DEFAULT_IDLE_TIMEOUT_MS, config.idleTimeoutMs)
        assertFalse(config.allowScratchWrites)
        assertFalse(config.isolatePerCall)
        assertNull(config.landlockCanary)
    }

    @Test
    fun `parseArgs parses all optional flags including isolate-per-call and allow-scratch-writes`() {
        val config =
            PortalNativeWorkerMain.parseArgs(
                arrayOf(
                    "--inherited-fd",
                    "3",
                    "--max-request-bytes",
                    "4096",
                    "--max-response-bytes",
                    "8192",
                    "--max-capabilities",
                    "2",
                    "--idle-timeout-ms",
                    "1500",
                    "--landlock-canary",
                    "/tmp/canary",
                    "--allow-scratch-writes",
                    "--isolate-per-call",
                ),
            )
        assertEquals(3, config.inheritedFd)
        assertEquals(4096, config.maxRequestBytes)
        assertEquals(8192, config.maxResponseBytes)
        assertEquals(2, config.maxCapabilities)
        assertEquals(1500L, config.idleTimeoutMs)
        assertEquals(Path.of("/tmp/canary"), config.landlockCanary)
        assertTrue(config.allowScratchWrites)
        assertTrue(config.isolatePerCall)
    }

    @Test
    fun `parseArgs rejects missing invalid duplicate and unknown arguments`() {
        val invalidCases =
            listOf(
                emptyArray(),
                arrayOf("--inherited-fd"),
                arrayOf("--inherited-fd", "abc"),
                arrayOf("--inherited-fd", "4"),
                arrayOf("--inherited-fd", "3", "--inherited-fd", "3"),
                arrayOf("--inherited-fd", "3", "--unknown-flag"),
                arrayOf("--inherited-fd", "3", "--max-request-bytes", "0"),
                arrayOf("--inherited-fd", "3", "--max-request-bytes", "abc"),
                arrayOf("--inherited-fd", "3", "--max-request-bytes", (PortalFrame.MAX_PAYLOAD + 1).toString()),
                arrayOf("--inherited-fd", "3", "--max-response-bytes", "0"),
                arrayOf("--inherited-fd", "3", "--max-capabilities", "-1"),
                arrayOf("--inherited-fd", "3", "--max-capabilities", (PortalFrame.MAX_FDS + 1).toString()),
                arrayOf("--inherited-fd", "3", "--idle-timeout-ms", "0"),
                arrayOf("--inherited-fd", "3", "--idle-timeout-ms", "not-a-number"),
                arrayOf("--inherited-fd", "3", "--landlock-canary", ""),
                arrayOf("--inherited-fd", "3", "--landlock-canary", "--allow-scratch-writes"),
                arrayOf("--inherited-fd", "3", "--allow-scratch-writes", "--allow-scratch-writes"),
                arrayOf("--inherited-fd", "3", "--isolate-per-call", "--isolate-per-call"),
            )
        for (args in invalidCases) {
            assertFailsWith<IllegalArgumentException>("Expected rejection for args=${args.toList()}") {
                PortalNativeWorkerMain.parseArgs(args)
            }
        }
    }

    @Test
    fun `dispatchBuiltin echoes payloads and rejects unknown generated methods`() {
        val payload = "hello-native-wx".toByteArray(Charsets.UTF_8)
        assertContentEquals(payload, PortalNativeWorkerMain.dispatchBuiltin(PortalMethod.Echo, payload, emptyList()))
        assertFailsWith<UnknownPortalMethod> {
            PortalNativeWorkerMain.dispatchBuiltin(PortalMethod.Generated(1234), ByteArray(0), emptyList())
        }
        assertEquals(NativeConstants.EPERM, PortalNativeWorkerMain.expectedWxErrno())
        val wxProbe = PortalNativeWorkerMain.dispatchBuiltin(PortalMethod.Generated(PortalNativeWorkerMain.MMAP_WX_PROBE_METHOD_ID), ByteArray(0), emptyList())
        assertEquals(Int.SIZE_BYTES, wxProbe.size)
        val wxErrno = ByteBuffer.wrap(wxProbe).order(ByteOrder.BIG_ENDIAN).int
        assertTrue(wxErrno >= 0)
    }

    @Test
    fun `writeBestEffortError handles message null-message and NativeWorkerConfig equality`() {
        val originalErr = System.err
        val buffer = java.io.ByteArrayOutputStream()
        try {
            System.setErr(java.io.PrintStream(buffer, true, Charsets.UTF_8))
            PortalNativeWorkerMain.writeBestEffortError(IllegalStateException("boom"))
            PortalNativeWorkerMain.writeBestEffortError(IllegalStateException())
        } finally {
            System.setErr(originalErr)
        }
        val output = buffer.toString(Charsets.UTF_8)
        assertTrue("boom" in output)
        assertTrue(IllegalStateException::class.java.name in output)

        val base = PortalNativeWorkerMain.NativeWorkerConfig(inheritedFd = 3)
        val same = base.copy()
        assertEquals(base, same)
        assertEquals(base.hashCode(), same.hashCode())
        assertTrue("inheritedFd=3" in base.toString())
        assertEquals(PortalNativeWorkerMain.NativeWorkerConfig(inheritedFd = 3, isolatePerCall = true), base.copy(isolatePerCall = true))
        val (fd, maxReq, maxResp, maxCap, idle, scratch, iso, canary) = base
        assertEquals(3, fd)
        assertEquals(PortalFrame.MAX_PAYLOAD, maxReq)
        assertEquals(PortalFrame.MAX_PAYLOAD, maxResp)
        assertEquals(PortalFrame.MAX_FDS, maxCap)
        assertEquals(PortalNativeWorkerMain.DEFAULT_IDLE_TIMEOUT_MS, idle)
        assertFalse(scratch)
        assertFalse(iso)
        assertNull(canary)
        val probe = PortalNativeWorkerMain.probeMmapWxErrno(LinuxNative.snapshot())
        assertEquals(Int.SIZE_BYTES, probe.size)
        val customCanary = Path.of("/tmp/test-canary")
        val full = base.copy(landlockCanary = customCanary, allowScratchWrites = true, isolatePerCall = true)
        assertEquals(customCanary, full.landlockCanary)
        assertTrue(full.allowScratchWrites)
        assertTrue(full.isolatePerCall)
        assertTrue(full != base)

        val epermEngine =
            object : io.mazewall.platform.engine.NativeEngine by LinuxNative.snapshot() {
                override val fileSystem =
                    object : io.mazewall.platform.engine.NativeFileSystem by LinuxNative.snapshot().fileSystem {
                        override fun mmap(
                            addr: Long,
                            length: Long,
                            prot: io.mazewall.platform.lifecycle.MmapProt,
                            flags: io.mazewall.platform.lifecycle.MmapFlags,
                            fd: io.mazewall.platform.fd.FileDescriptor<*, io.mazewall.platform.fd.FdState.Open, io.mazewall.platform.fd.FdOwnership>,
                            offset: Long,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L)
                    }
            }
        val deniedBytes = PortalNativeWorkerMain.probeMmapWxErrno(epermEngine)
        assertEquals(NativeConstants.EPERM, ByteBuffer.wrap(deniedBytes).order(ByteOrder.BIG_ENDIAN).int)

        val sleepPayload = ByteBuffer
            .allocate(Int.SIZE_BYTES)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(1)
            .array()
        val sleepReply = PortalNativeWorkerMain.dispatchBuiltin(PortalMethod.Sleep, sleepPayload, emptyList(), epermEngine)
        assertEquals(0, sleepReply.size)
        val dispatcher = PortalNativeWorkerMain.createDispatcher(PortalFrame.MAX_PAYLOAD, epermEngine)
        val echoed = dispatcher.dispatch(PortalMethod.Echo, byteArrayOf(1, 2, 3), emptyList())
        assertContentEquals(byteArrayOf(1, 2, 3), echoed)
        val probed = dispatcher.dispatch(PortalMethod.Generated(PortalNativeWorkerMain.MMAP_WX_PROBE_METHOD_ID), ByteArray(0), emptyList())
        assertEquals(NativeConstants.EPERM, ByteBuffer.wrap(probed).order(ByteOrder.BIG_ENDIAN).int)

        var munmapCalledWith: Pair<Long, Long>? = null
        val allowEngine =
            object : io.mazewall.platform.engine.NativeEngine by LinuxNative.snapshot() {
                override val fileSystem =
                    object : io.mazewall.platform.engine.NativeFileSystem by LinuxNative.snapshot().fileSystem {
                        override fun mmap(
                            addr: Long,
                            length: Long,
                            prot: io.mazewall.platform.lifecycle.MmapProt,
                            flags: io.mazewall.platform.lifecycle.MmapFlags,
                            fd: io.mazewall.platform.fd.FileDescriptor<*, io.mazewall.platform.fd.FdState.Open, io.mazewall.platform.fd.FdOwnership>,
                            offset: Long,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(4096L)
                    }
                override val raw =
                    object : io.mazewall.platform.engine.RawSyscallOperations by LinuxNative.snapshot().raw {
                        override fun syscall(
                            nr: Long,
                            a1: io.mazewall.platform.syscall.NativeArg,
                            a2: io.mazewall.platform.syscall.NativeArg,
                            a3: io.mazewall.platform.syscall.NativeArg,
                            a4: io.mazewall.platform.syscall.NativeArg,
                            a5: io.mazewall.platform.syscall.NativeArg,
                            a6: io.mazewall.platform.syscall.NativeArg,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            val expectedMunmap =
                                io.mazewall.platform.syscall.Syscall.MUNMAP
                                    .numberFor(
                                        io.mazewall.platform.syscall.Arch
                                        .current(),
                                    ).toLong()
                            if (nr == expectedMunmap &&
                                a1 is io.mazewall.platform.syscall.NativeArg.LongArg &&
                                a2 is io.mazewall.platform.syscall.NativeArg.LongArg
                            ) {
                                munmapCalledWith = a1.value to a2.value
                            }
                            return LinuxNative.SyscallResult.Success(0L)
                        }
                    }
            }
        val allowedBytes = PortalNativeWorkerMain.probeMmapWxErrno(allowEngine)
        assertEquals(0, ByteBuffer.wrap(allowedBytes).order(ByteOrder.BIG_ENDIAN).int)
        assertEquals(4096L to 4096L, munmapCalledWith)
        assertFailsWith<IllegalStateException> {
            PortalNativeWorkerMain.validateConfig(base.copy(isolatePerCall = true))
        }
        assertNull(PortalNativeWorkerMain.validateConfig(base.copy(isolatePerCall = false)))
        assertFailsWith<NoSuchElementException> {
            PortalNativeWorkerMain.dispatchBuiltin(PortalMethod.Checksum, ByteArray(0), emptyList(), allowEngine)
        }
        val strictPolicy = io.mazewall.enforcer.api.PortalWorkerContainment
            .expectedWorkerPolicy(allowScratchFsWrites = false, allowMmapExec = false)
        PortalNativeWorkerMain.verifyExpectedPolicy(strictPolicy, allowScratchWrites = false)
        assertFailsWith<IllegalStateException> {
            PortalNativeWorkerMain.verifyExpectedPolicy(strictPolicy, allowScratchWrites = true)
        }
        val complete =
            io.mazewall.enforcer.api.InstallationProgress(
                processWide = true,
                seccompApplied = true,
                landlockApplied = true,
            )
        PortalNativeWorkerMain.validateReceiptFlags(
            fallback = io.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL,
            processWide = true,
            landlockApplied = true,
            progress = complete,
        )
        val nonFailFallback = io.mazewall.enforcer.api.Platform.FallbackBehavior.entries
            .first { it != io.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL }
        val invalidFlags =
            listOf(
                Triple(nonFailFallback, true, complete),
                Triple(io.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL, false, complete),
                Triple(io.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL, true, null),
                Triple(io.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL, true, complete.copy(processWide = false)),
                Triple(io.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL, true, complete.copy(seccompApplied = false)),
                Triple(io.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL, true, complete.copy(landlockApplied = false)),
            )
        for ((fb, pw, prog) in invalidFlags) {
            assertFailsWith<IllegalStateException> {
                PortalNativeWorkerMain.validateReceiptFlags(fb, pw, landlockApplied = true, progress = prog)
            }
        }
        assertFailsWith<IllegalStateException> {
            PortalNativeWorkerMain.validateReceiptFlags(
                io.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL,
                processWide = true,
                landlockApplied = false,
                progress = complete,
            )
        }
    }

    @Test
    fun `probeMmapWxErrno encodes syscall error or success cleanly`() {
        val result = PortalNativeWorkerMain.probeMmapWxErrno(LinuxNative.snapshot())
        assertEquals(Int.SIZE_BYTES, result.size)
        val errno = ByteBuffer.wrap(result).order(ByteOrder.BIG_ENDIAN).int
        assertTrue(errno >= 0, "Expected non-negative errno from mmap probe, got $errno")
    }
}
