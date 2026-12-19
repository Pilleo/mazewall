package io.mazewall.platform.syscall

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SyscallLinuxNameTest {
    @Test
    fun `all syscalls round-trip through unique lowercase Linux UAPI names`() {
        val seen = HashSet<String>()
        val nameRegex = Regex("[a-z0-9_]+")
        for (entry in Syscall.entries) {
            val linuxName = entry.linuxName
            assertTrue(nameRegex.matches(linuxName), "Invalid Linux syscall name '$linuxName' for $entry")
            assertTrue(seen.add(linuxName), "Duplicate Linux syscall name '$linuxName'")
            assertEquals(entry, Syscall.fromLinuxName(linuxName), "Round-trip failed for $entry")
        }
        assertEquals(Syscall.entries.size, seen.size)
    }

    @Test
    fun `linuxName lookup is strict and maps FSTATAT to newfstatat`() {
        assertEquals("newfstatat", Syscall.FSTATAT.linuxName)
        assertEquals(Syscall.FSTATAT, Syscall.fromLinuxName("newfstatat"))
        assertNull(Syscall.fromLinuxName("fstatat"))
        assertEquals(Syscall.OPENAT, Syscall.fromLinuxName("openat"))
        assertNull(Syscall.fromLinuxName("OPENAT"))
        assertNull(Syscall.fromLinuxName("Openat"))
        assertNull(Syscall.fromLinuxName(""))
    }

    @Test
    fun `fromNumber round-trips all available syscalls on AMD64 and AARCH64`() {
        for (arch in listOf(Arch.AMD64, Arch.AARCH64)) {
            val seenNumbers = HashSet<Int>()
            for (entry in Syscall.entries) {
                val nr = entry.numberFor(arch)
                if (nr >= 0) {
                    if (seenNumbers.add(nr)) {
                        assertEquals(entry, Syscall.fromNumber(arch, nr), "Reverse lookup failed for $entry ($nr) on $arch")
                    }
                }
            }
            assertNull(Syscall.fromNumber(arch, -1))
            assertNull(Syscall.fromNumber(arch, 9999))
        }
        assertEquals(Syscall.READ, Syscall.fromNumber(Arch.AMD64, 0))
        val synthetic = Arch.AMD64.copy(name = "synthetic", read = 999)
        assertEquals(Syscall.READ, Syscall.fromNumber(synthetic, 999))
        assertNull(Syscall.fromNumber(synthetic, 12345))
        assertNull(Syscall.fromNumber(synthetic, -1))
    }
}
