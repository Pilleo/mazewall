package dev.mazewall.profiler.compiler

import dev.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class OpenFlagsDecoderTest {
    @Test
    fun `aarch64 O_TMPFILE is classified as write and distinct from O_DIRECTORY`() {
        val arm64Tmpfile = 0x404000L
        val arm64Directory = 0x4000L
        assertEquals(arm64Tmpfile, LinuxOpenFlags.flagValue("O_TMPFILE", Arch.AARCH64))
        assertEquals(arm64Directory, LinuxOpenFlags.flagValue("O_DIRECTORY", Arch.AARCH64))
        assertTrue(LinuxOpenFlags.isWrite(arm64Tmpfile, Arch.AARCH64))
        assertFalse(LinuxOpenFlags.isWrite(arm64Directory, Arch.AARCH64))
        assertFalse(LinuxOpenFlags.isWrite(0x400000L, Arch.AARCH64))
        assertEquals(OpenAccessMode.WRITE, LinuxOpenFlags.classifyMode(arm64Tmpfile, Arch.AARCH64))
        assertEquals(OpenAccessMode.READ, LinuxOpenFlags.classifyMode(arm64Directory, Arch.AARCH64))
    }

    @Test
    fun `x86_64 O_TMPFILE uses x86 directory bit`() {
        val x86Tmpfile = 0x410000L
        val x86Directory = 0x10000L
        assertEquals(x86Tmpfile, LinuxOpenFlags.flagValue("O_TMPFILE", Arch.AMD64))
        assertTrue(LinuxOpenFlags.isWrite(x86Tmpfile, Arch.AMD64))
        assertFalse(LinuxOpenFlags.isWrite(x86Directory, Arch.AMD64))
        assertFalse(LinuxOpenFlags.isWrite(0x404000L, Arch.AMD64))
    }
}
