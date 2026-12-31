package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.internal.ffi.RealPlatformProvider
import dev.mazewall.enforcer.internal.seccomp.BpfFilter
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import kotlin.test.assertEquals

class PlatformDiagnosticsTest {
    @TempDir
    lateinit var tempDir: File

    @Test
    fun `test yama scope parsing values`() {
        val yamaFile = File(tempDir, "ptrace_scope")
        val provider = RealPlatformProvider.withYamaPath(yamaFile.absolutePath)

        // Classic (0)
        yamaFile.writeText("0\n")
        assertEquals(YamaPtraceScope.Classic, provider.getYamaPtraceScope())

        // Restricted (1)
        yamaFile.writeText("1")
        assertEquals(YamaPtraceScope.Restricted, provider.getYamaPtraceScope())

        // AdminOnly (2)
        yamaFile.writeText("  2  ")
        assertEquals(YamaPtraceScope.AdminOnly, provider.getYamaPtraceScope())

        // Disabled (3)
        yamaFile.writeText("3")
        assertEquals(YamaPtraceScope.Disabled, provider.getYamaPtraceScope())

        // Unknown (99)
        yamaFile.writeText("99")
        assertEquals(YamaPtraceScope.Unknown(99), provider.getYamaPtraceScope())

        // Invalid content
        yamaFile.writeText("not-a-number")
        assertEquals(YamaPtraceScope.Unavailable, provider.getYamaPtraceScope())
    }

    @Test
    fun `test yama scope unavailable when file missing`() {
        val provider = RealPlatformProvider.withYamaPath(File(tempDir, "does-not-exist").absolutePath)
        assertEquals(YamaPtraceScope.Unavailable, provider.getYamaPtraceScope())
    }
}
