package dev.mazewall.ffi

import dev.mazewall.ffi.internal.RealNativeEngine
import dev.mazewall.ffi.internal.RealNativeFileSystem
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.fd.use
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.util.Locale

class MemfdNativeEngineTest {
    private val isLinux: Boolean =
        System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

    @Test
    fun `memfdCreate returns success on first call without fallback`() {
        val calls = mutableListOf<Pair<String, Int>>()
        val flags = NativeConstants.MFD_CLOEXEC or NativeConstants.MFD_ALLOW_SEALING or NativeConstants.MFD_NOEXEC_SEAL
        val expected = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(42L)

        val result =
            RealNativeFileSystem.memfdCreate("normal", flags) { name, callFlags ->
                calls += name to callFlags
                expected
            }

        assertEquals(listOf("normal" to flags), calls)
        assertEquals(expected, result)
    }

    @Test
    fun `memfdCreate falls back from MFD_NOEXEC_SEAL EINVAL without applying F_SEAL_EXEC`() {
        val calls = mutableListOf<Pair<String, Int>>()
        val flags = NativeConstants.MFD_CLOEXEC or NativeConstants.MFD_ALLOW_SEALING or NativeConstants.MFD_NOEXEC_SEAL
        val expectedFallbackFlags = NativeConstants.MFD_CLOEXEC or NativeConstants.MFD_ALLOW_SEALING
        val fallbackSuccess = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(77L)

        val result =
            RealNativeFileSystem.memfdCreate("fallback", flags) { name, callFlags ->
                calls += name to callFlags
                if (calls.size == 1) {
                    LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
                } else {
                    fallbackSuccess
                }
            }

        assertEquals(listOf("fallback" to flags, "fallback" to expectedFallbackFlags), calls)
        assertEquals(fallbackSuccess, result)
    }

    @Test
    fun `memfdCreate passes non-EINVAL errors through without fallback`() {
        val flags = NativeConstants.MFD_CLOEXEC or NativeConstants.MFD_ALLOW_SEALING or NativeConstants.MFD_NOEXEC_SEAL
        for (errno in listOf(NativeConstants.EPERM, NativeConstants.ENOSYS, NativeConstants.EACCES)) {
            var callCount = 0
            val result =
                RealNativeFileSystem.memfdCreate("err-$errno", flags) { _, _ ->
                    callCount++
                    LinuxNative.SyscallResult.Error(errno, -1L)
                }

            assertEquals(1, callCount, "errno=$errno must not trigger fallback")
            val error = assertInstanceOf(LinuxNative.SyscallResult.Error::class.java, result)
            assertEquals(errno, error.errno)
        }
    }

    @Test
    fun `memfdCreate does not retry EINVAL when MFD_NOEXEC_SEAL is absent`() {
        val flags = NativeConstants.MFD_CLOEXEC or NativeConstants.MFD_ALLOW_SEALING
        var callCount = 0

        val result =
            RealNativeFileSystem.memfdCreate("no-noexec", flags) { _, _ ->
                callCount++
                LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
            }

        assertEquals(1, callCount)
        val error = assertInstanceOf(LinuxNative.SyscallResult.Error::class.java, result)
        assertEquals(NativeConstants.EINVAL, error.errno)
    }

    @Test
    fun `memfdCreate rejects embedded NUL without invoking syscall`() {
        var callCount = 0
        assertThrows<IllegalArgumentException> {
            RealNativeFileSystem.memfdCreate("bad\u0000name", NativeConstants.MFD_CLOEXEC) { _, _ ->
                callCount++
                LinuxNative.SyscallResult.Success(1L)
            }
        }
        assertEquals(0, callCount)
    }

    @Test
    fun `real memfdCreate writes seals queries seals and blocks write with EPERM`() {
        assumeTrue(isLinux)
        val flags = NativeConstants.MFD_CLOEXEC or NativeConstants.MFD_ALLOW_SEALING or NativeConstants.MFD_NOEXEC_SEAL
        val seals =
            NativeConstants.F_SEAL_SEAL or
                NativeConstants.F_SEAL_SHRINK or
                NativeConstants.F_SEAL_GROW or
                NativeConstants.F_SEAL_WRITE
        RealNativeFileSystem
            .memfdCreate("mazewall-memfd-test", flags)
            .getFdOrThrow("memfd_create", FileDescriptorRole.Memfd)
            .use(RealNativeFileSystem) { fd ->
                NativeArena.ofConfined().use { arena ->
                    val payload = "sealed-payload".encodeToByteArray()
                    val buf = arena.allocate(payload.size.toLong())
                    ManagedSegment.copy(payload, 0, buf, 0L, payload.size)
                    val written = RealNativeEngine.memory.write(fd, buf, payload.size.toLong()).getOrThrow("write memfd")
                    assertEquals(payload.size.toLong(), written)

                    RealNativeFileSystem.fcntlAddSeals(fd, seals).getOrThrow("F_ADD_SEALS")
                    val activeSeals = RealNativeFileSystem.fcntlGetSeals(fd).getOrThrow("F_GET_SEALS").toInt()
                    assertTrue((activeSeals and seals) == seals, "expected seals $seals, got $activeSeals")

                    val postSealWrite = RealNativeEngine.memory.write(fd, buf, payload.size.toLong())
                    val error = assertInstanceOf(LinuxNative.SyscallResult.Error::class.java, postSealWrite)
                    assertEquals(NativeConstants.EPERM, error.errno)
                }
            }
    }

    @Test
    fun `real fallback flags create writable memfd without F_SEAL_EXEC`() {
        assumeTrue(isLinux)
        val fallbackFlags = NativeConstants.MFD_CLOEXEC or NativeConstants.MFD_ALLOW_SEALING
        RealNativeFileSystem
            .memfdCreate("mazewall-memfd-fallback-test", fallbackFlags)
            .getFdOrThrow("memfd_create fallback", FileDescriptorRole.Memfd)
            .use(RealNativeFileSystem) { fd ->
                val initialSeals = RealNativeFileSystem.fcntlGetSeals(fd).getOrThrow("F_GET_SEALS").toInt()
                assertEquals(0, initialSeals and NativeConstants.F_SEAL_EXEC)
                NativeArena.ofConfined().use { arena ->
                    val payload = byteArrayOf(1, 2, 3, 4)
                    val buf = arena.allocate(payload.size.toLong())
                    ManagedSegment.copy(payload, 0, buf, 0L, payload.size)
                    val written = RealNativeEngine.memory.write(fd, buf, payload.size.toLong()).getOrThrow("write fallback memfd")
                    assertEquals(payload.size.toLong(), written)
                }
            }
    }

    @Test
    fun `fcntlAddSeals and fcntlGetSeals fail with EBADF on closed descriptor`() {
        assumeTrue(isLinux)
        val fd =
            RealNativeFileSystem
                .memfdCreate("mazewall-memfd-closed", NativeConstants.MFD_CLOEXEC or NativeConstants.MFD_ALLOW_SEALING)
                .getFdOrThrow("memfd_create", FileDescriptorRole.Memfd)
        fd.close(RealNativeFileSystem)

        val addResult = RealNativeFileSystem.fcntlAddSeals(fd, NativeConstants.F_SEAL_SEAL)
        val getResult = RealNativeFileSystem.fcntlGetSeals(fd)
        assertEquals(NativeConstants.EBADF, assertInstanceOf(LinuxNative.SyscallResult.Error::class.java, addResult).errno)
        assertEquals(NativeConstants.EBADF, assertInstanceOf(LinuxNative.SyscallResult.Error::class.java, getResult).errno)
    }
}
