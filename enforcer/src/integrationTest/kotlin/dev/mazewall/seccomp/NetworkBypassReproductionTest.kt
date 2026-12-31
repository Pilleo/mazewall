package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.ContainmentViolationException
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.NativeArg
import org.junit.jupiter.api.Test
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.assertTrue
import kotlin.test.fail

class NetworkBypassReproductionTest : BaseIntegrationTest() {
    @Test
    @EnabledIfLinuxAndSupported
        fun `reproduce sendmmsg and recvmmsg bypass under NO_NETWORK`() {
        val executor = Executors.newSingleThreadExecutor()

        try {
            executor
                .submit {
                    verifyMmsgBlockedUnderNoNetwork()
                }.get(10, TimeUnit.SECONDS)
        } catch (e: ExecutionException) {
            val cause = e.cause
            if (cause is ContainmentViolationException) {
                // If we get here, it means ContainedExecutors caught the EPERM correctly from our manual syscalls!
                // Wait, ContainedExecutors maps EPERM to ContainmentViolationException for known operations if we used java networking,
                // but direct LinuxNative.raw.syscall doesn't throw, it returns a SyscallResult.
                // If the direct syscall caused a SIGSYS (kill thread), the future would fail.
                // However, our default action is ACT_ERRNO which returns EPERM in the SyscallResult.
                // So the syscall SHOULD return normally with errno=1, and we check that manually above.
                // If a ContainmentViolationException was thrown, it's fine too.
                return
            }
            if (cause is IllegalStateException && cause.message?.contains("SECURITY BYPASS") == true) {
                fail(cause.message)
            }
            throw e
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    private fun verifyMmsgBlockedUnderNoNetwork() {
        ContainedExecutors
            .installOnCurrentThread(
                ProcessPolicyBuilder
            .denyList()
            .allowNonThreadClone()
            .blockNetwork()
            .build(),
            ).use { receipt ->
            receipt.requireInstalled()
            runCatching {
                val osArch = System.getProperty("os.arch")
                val isAarch64 = osArch == "aarch64" || osArch == "arm64"
                val sendmmsgNr = if (isAarch64) 269L else 307L
                val recvmmsgNr = if (isAarch64) 268L else 299L
                // Attempt sendmmsg (even with invalid args, seccomp EPERM should trigger first before kernel EINVAL/EBADF)
                assertSyscallEperm(
                    "sendmmsg",
                    LinuxNative.raw.syscall(sendmmsgNr, NativeArg.NullArg, NativeArg.NullArg, NativeArg.NullArg, NativeArg.NullArg),
                )
                assertSyscallEperm(
                    "recvmmsg",
                    LinuxNative.raw.syscall(recvmmsgNr, NativeArg.NullArg, NativeArg.NullArg, NativeArg.NullArg, NativeArg.NullArg, NativeArg.NullArg),
                )
            }.getOrElse {
                throw dev.mazewall.enforcer.internal
                    .containmentFailureForCaller(it)
            }
        }
    }

    private fun assertSyscallEperm(
        name: String,
        result: LinuxNative.SyscallResult<Long, *>,
    ) {
        if (result is LinuxNative.SyscallResult.Error) {
            check(result.errno == 1) { "SECURITY BYPASS: $name reached the kernel! Errno was ${result.errno} instead of EPERM(1)" }
        } else {
            error("SECURITY BYPASS: $name reached the kernel and succeeded (unexpected)!")
        }
    }
}
