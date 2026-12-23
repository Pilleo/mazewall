package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.JvmEffect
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
}
