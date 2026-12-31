package dev.mazewall

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.RuntimeSnapshot
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Test

class NativeRuntimeSnapshotTest {
    @Test
    fun capturedProvider() {
        val capabilityA = object : NativeStackContexts by UnsupportedNativeStackContexts {}
        val capabilityB = object : NativeStackContexts by UnsupportedNativeStackContexts {}
        val first = object : MockNativeEngine(), NativeStackContextProvider {
            override val stackContexts = capabilityA
        }
        val second = object : MockNativeEngine(), NativeStackContextProvider {
            override val stackContexts = capabilityB
        }
        LinuxNative.setEngine(first)
        val snapshot = LinuxNative.snapshot()
        LinuxNative.setEngine(second)
        assertSame(capabilityA, snapshot.stackContextsOrUnsupported())
        LinuxNative.resetToDefault()
        assertSame(capabilityA, snapshot.stackContexts)
        assertSame(UnsupportedNativeStackContexts, LinuxNative.snapshot().stackContexts)
    }

    @AfterEach
    fun resetEngine() {
        LinuxNative.resetToDefault()
    }

    @Test
    fun `snapshot keeps one engine after a global test swap`() {
        val first = MockNativeEngine()
        val second = MockNativeEngine()
        LinuxNative.setEngine(first)
        val snapshot = LinuxNative.snapshot()

        LinuxNative.setEngine(second)

        assertSame(first, snapshot.engineIdentity)
        assertSame(first.fileSystem, snapshot.fileSystem)
    }
}
