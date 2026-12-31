package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SyscallEffectMapperParityTest {
    @Test
    fun `io_uring network mutation and statat syscalls map to expected JvmEffects`() {
        for (name in listOf("io_uring_setup", "io_uring_enter", "io_uring_register")) {
            assertEquals(setOf(JvmEffect.JVM_EFFECT_IO_URING), SyscallEffectMapper.deriveEffects(name, null))
        }
        for (name in listOf("sendto", "sendmsg", "sendmmsg", "recvfrom", "recvmsg", "recvmmsg")) {
            assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM), SyscallEffectMapper.deriveEffects(name, null))
        }
        for (name in listOf("fchmod", "fchown", "utime", "utimes", "utimensat")) {
            assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE), SyscallEffectMapper.deriveEffects(name, null))
        }
        for (name in listOf("fstatat", "newfstatat", "statx")) {
            assertTrue(JvmEffect.JVM_EFFECT_FS_READ in SyscallEffectMapper.deriveEffects(name, null))
        }
    }

    @Test
    fun `flagless open openat and openat2 fail closed to READ and WRITE while explicit flags are preserved`() {
        val expectedConservative = setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        for (name in listOf("open", "openat", "openat2")) {
            assertEquals(expectedConservative, SyscallEffectMapper.deriveEffects(name, null))
            assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ), SyscallEffectMapper.deriveEffects(name, setOf(JvmEffect.JVM_EFFECT_FS_READ)))
            assertEquals(
                setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                SyscallEffectMapper.deriveEffects(name, setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)),
            )
        }
    }

    @Test
    fun `negative bitmask unknown flags and lowercase flags fail closed to READ and WRITE`() {
        val expected = setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        assertEquals(expected, SyscallEffectMapper.openEffectsFromBitmask(-1L))
        assertEquals(expected, SyscallEffectMapper.openEffectsFromBitmask(0x200040L))
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ), SyscallEffectMapper.openEffectsFromBitmask(0x200000L))
        assertEquals(expected, SyscallEffectMapper.openEffectsFromBitmask(2L))
        assertEquals(expected, SyscallEffectMapper.openEffectsFromFlagNames(emptyList()))
        assertEquals(expected, SyscallEffectMapper.openEffectsFromFlagNames(listOf("o_wronly")))
        assertEquals(expected, SyscallEffectMapper.openEffectsFromFlagNames(listOf("O_RDONLY", "O_UNKNOWN")))
        assertEquals(expected, SyscallEffectMapper.openEffectsFromFlagNames(listOf("O_PATH", "O_CREAT")))
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ), SyscallEffectMapper.openEffectsFromFlagNames(listOf("O_PATH")))
        assertEquals(expected, SyscallEffectMapper.openEffectsFromFlagNames(listOf("O_RDWR")))
    }

    @Test
    fun `maps new fs syscalls respects netProto restricts socketpair and identifies shared objects`() {
        for (name in listOf("fchmodat2", "mknod", "mknodat", "setxattr", "fremovexattr", "fallocate", "copy_file_range")) {
            assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE), SyscallEffectMapper.deriveEffects(name, null))
        }
        for (name in listOf("getxattr", "lgetxattr", "fgetxattr", "listxattr", "llistxattr", "flistxattr")) {
            assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ), SyscallEffectMapper.deriveEffects(name, null))
        }
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP), SyscallEffectMapper.deriveEffects("sendto", null, "tcp"))
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET), SyscallEffectMapper.deriveEffects("recvmsg", null, "unix"))
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM), SyscallEffectMapper.deriveEffects("sendmsg", null, "udp"))
        for (unknown in listOf("raw", "packet", "sctp", "netlink")) {
            assertEquals(emptySet<JvmEffect>(), SyscallEffectMapper.deriveEffects("connect", null, unknown))
            assertEquals(emptySet<JvmEffect>(), SyscallEffectMapper.deriveEffects("bind", null, unknown))
            assertEquals(emptySet<JvmEffect>(), SyscallEffectMapper.deriveEffects("sendto", null, unknown))
        }
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET), SyscallEffectMapper.deriveEffects("socketpair", null, null))
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET), SyscallEffectMapper.deriveEffects("socketpair", null, "unix"))
        assertEquals(emptySet<JvmEffect>(), SyscallEffectMapper.deriveEffects("socketpair", null, "tcp"))
        assertEquals(emptySet<JvmEffect>(), SyscallEffectMapper.deriveEffects("socketpair", null, "udp"))
        assertTrue(SyscallEffectMapper.isSharedObjectPath("/opt/app/libfoo.so"))
        assertTrue(SyscallEffectMapper.isSharedObjectPath("/usr/lib/libz.so.1.2"))
        assertTrue(SyscallEffectMapper.isSharedObjectPath("/tmp/libduckdb_java.so_linux_amd64"))
        assertTrue(SyscallEffectMapper.isSharedObjectPath("/tmp/libduckdb_java.so_linux_arm64"))
        assertTrue(!SyscallEffectMapper.isSharedObjectPath("/opt/app/libfoo.so.bak"))
        assertTrue(!SyscallEffectMapper.isSharedObjectPath("/tmp/libduckdb_java.so_macos_arm64"))
        assertTrue(!SyscallEffectMapper.isSharedObjectPath("/tmp/libduckdb_java.so_windows_amd64"))
        assertTrue(!SyscallEffectMapper.isSharedObjectPath("/tmp/libduckdb_java.so_linux_amd64.sha256"))
        assertTrue(!SyscallEffectMapper.isSharedObjectPath("/tmp/libjansi.jnilib"))
    }
}
