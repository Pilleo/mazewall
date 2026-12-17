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
}
