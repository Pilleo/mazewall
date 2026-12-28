package io.mazewall.ffi.networking

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.internal.ffi.RealPlatformProvider
import io.mazewall.enforcer.internal.seccomp.BpfFilter
import io.mazewall.ffi.enforcer.networking.SupervisorSeccompNotifInstaller
import io.mazewall.platform.engine.*
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import io.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Test
import kotlin.test.*

class SupervisorInstallationFailureTest {
    @Test fun `failed NEW_LISTENER cannot return success or publish an installed stage`() {
        val native = MockNativeEngine().apply {
            onSyscall = { _, _, _, _, _, _, _ -> LinuxNative.SyscallResult.Error(22, -1L) }
        }
        var applied = false
        val failure = assertFailsWith<IllegalStateException> {
            SupervisorSeccompNotifInstaller.installOwned(
                native = native,
                userNotifSupported = true,
                socketPath = "/unused",
                filter = io.mazewall.enforcer.internal.seccomp.BpfFilter.build(
                    Arch.current(),
                    ProcessPolicyBuilder
                        .denyList()
                        .denyExecutableMappings()
                    .build()
                    .definition,
                ),
                processWide = false,
                connectWithRetry = { error("must not connect") },
                sendDescriptor = { _, _ -> error("must not send") },
                onFilterApplied = { applied = true },
                onSocketConnected = { _, _ -> error("must not initialize listener") },
            )
        }
        assertTrue(failure.message.orEmpty().contains("errno 22"))
        assertFalse(applied)
    }

    @Test fun `installOwned retries EINTR on PR_SET_NO_NEW_PRIVS and seccomp syscall`() {
        var setNnpCalls = 0
        var getNnpCalls = 0
        var seccompCalls = 0
        val native = MockNativeEngine().apply {
            process.onPrctl = { cmd ->
                when (cmd) {
                    is PrctlCommand.SetNoNewPrivs -> {
                        setNnpCalls++
                        if (setNnpCalls == 1) {
                            LinuxNative.SyscallResult.Error(io.mazewall.ffi.NativeConstants.EINTR, -1L)
                        } else {
                            LinuxNative.SyscallResult.Error(io.mazewall.ffi.NativeConstants.EPERM, -1L)
                        }
                    }
                    is PrctlCommand.GetNoNewPrivs -> {
                        getNnpCalls++
                        LinuxNative.SyscallResult.Success(1L)
                    }
                    else -> LinuxNative.SyscallResult.Success(0L)
                }
            }
            onSyscall = { _, _, _, _, _, _, _ ->
                seccompCalls++
                if (seccompCalls == 1) {
                    LinuxNative.SyscallResult.Error(io.mazewall.ffi.NativeConstants.EINTR, -1L)
                } else {
                    LinuxNative.SyscallResult.Error(22, -1L)
                }
            }
        }
        val failure = assertFailsWith<IllegalStateException> {
            SupervisorSeccompNotifInstaller.installOwned(
                native = native,
                userNotifSupported = true,
                socketPath = "/unused",
                filter = BpfFilter.build(
                    Arch.current(),
                    ProcessPolicyBuilder
                        .denyList()
                        .denyExecutableMappings()
                        .build()
                        .definition,
                ),
                processWide = false,
                connectWithRetry = { error("must not connect") },
                sendDescriptor = { _, _ -> error("must not send") },
                onFilterApplied = {},
                onSocketConnected = { _, _ -> error("must not initialize listener") },
            )
        }
        assertTrue(failure.message.orEmpty().contains("errno 22"))
        assertEquals(2, setNnpCalls)
        assertEquals(1, getNnpCalls)
        assertEquals(2, seccompCalls)
    }
}
