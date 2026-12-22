@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.enforcer.subprocess

import io.mazewall.core.FaultMatrix
import io.mazewall.enforcer.api.ProcAccess
import io.mazewall.enforcer.api.ProcessDegradedPolicy
import io.mazewall.enforcer.api.ProcessNetworkPolicy
import io.mazewall.enforcer.api.ProcessPolicyOptions
import io.mazewall.enforcer.api.ProcessRedirects
import io.mazewall.enforcer.api.ProcessSandboxSpec
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeSubprocess
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.syscall.Arch
import java.lang.ProcessBuilder.Redirect
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class EnforcerFaultMatrixTest {
    @Test
    fun `SubprocessStdioPreparation rolls back all pipe fds across every fault checkpoint and fatal Error`() {
        val baseEngine = LinuxNative.snapshot()
        val report =
            FaultMatrix.verifyRollback { control ->
                val spec =
                    ProcessSandboxSpec(
                        command = listOf("/bin/true"),
                        workingDir = Path.of("/tmp"),
                        readOnlyPaths = emptySet(),
                        readWritePaths = emptySet(),
                        extraExecutables = emptySet(),
                        environment = emptyMap(),
                        options =
                            ProcessPolicyOptions(
                                includeSystemLibraries = false,
                                procAccess = ProcAccess.NONE,
                                networkPolicy = ProcessNetworkPolicy.DenyAll,
                                degradedPolicy = ProcessDegradedPolicy.STRICT,
                            ),
                        redirects = ProcessRedirects(Redirect.PIPE, Redirect.PIPE, Redirect.PIPE, redirectErrorStream = false),
                    )
                var pipeCalls = 0
                val faultEngine: NativeEngine =
                    object : NativeEngine by baseEngine {
                        override val subprocess: NativeSubprocess =
                            object : NativeSubprocess by baseEngine.subprocess {
                                override fun pipe2(
                                    fdsOut: io.mazewall.ffi.memory.ManagedSegment,
                                    flags: Int,
                                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                                    control.checkpoint("pipe2-${++pipeCalls}")
                                    return baseEngine.subprocess.pipe2(fdsOut, flags)
                                }
                            }
                    }
                val stdio = SubprocessStdioPreparation.prepareStdio(spec, faultEngine)
                AutoCloseable {
                    val cleanup = ResourceRetirement()
                    stdio.allOwnedFds().forEach { fd ->
                        if (fd.isLiveForIo()) cleanup.attempt { fd.close(baseEngine.fileSystem) }
                    }
                    cleanup.finish()
                }
            }
        assertEquals(listOf("pipe2-1", "pipe2-2", "pipe2-3"), report.discoveredCheckpoints)
        assertTrue(report.executedFaultRuns >= 6)
    }

    @Test
    fun `SealedSpawnerProtocol rejects non-positive and overflowing maxDurationMillis`() {
        val valid = validateSealedSpawnerDurationMillis(1_000L)
        assertEquals(1_000L, valid)
        kotlin.test.assertFailsWith<IllegalArgumentException> {
            validateSealedSpawnerDurationMillis(0L)
        }
        kotlin.test.assertFailsWith<IllegalArgumentException> {
            validateSealedSpawnerDurationMillis(-100L)
        }
        kotlin.test.assertFailsWith<IllegalArgumentException> {
            validateSealedSpawnerDurationMillis(Long.MAX_VALUE)
        }
        kotlin.test.assertFailsWith<IllegalArgumentException> {
            validateSealedSpawnerDurationMillis(MAX_SEALED_SPAWNER_DURATION_MILLIS + 1L)
        }
        assertEquals(Arch.current(), Arch.current())
    }
}
