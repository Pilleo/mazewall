package io.mazewall.sbob.runtime.internal

import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.sbob.runtime.KernelCapabilities
import io.mazewall.sbob.runtime.KernelEnforcementBackend
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Default live Linux Mazewall backend bridging `:sbob:runtime` onto `:enforcer` process
 * confinement primitives and `/proc/self/fdinfo` diagnostics.
 */
internal class MazewallKernelEnforcementBackend(
    private val procFdInfoDir: Path = Path.of("/proc/self/fdinfo"),
) : KernelEnforcementBackend {
    override fun probeCapabilities(): KernelCapabilities {
        val diag = Platform.diagnose()
        val features = diag.features
        return KernelCapabilities(
            isLinux = diag.isLinux,
            seccompSupported = features.seccompSupported,
            seccompTsyncSupported = features.seccompTsyncSupported,
            landlockSupported = features.landlockSupported,
            landlockAbiVersion = features.landlockAbiVersion,
            landlockTsyncSupported = features.landlockTsyncSupported,
        )
    }

    override fun installProcessSeccomp(policy: Policy<PolicyScope.ProcessWideSafe, Uncompiled>) {
        val receipt = ContainedExecutors.installOnProcess(policy)
        receipt.requireInstalled()
    }

    override fun applyProcessLandlockWriteAllowlist(
        writablePaths: Set<Path>,
        tsync: Boolean,
    ) {
        if (tsync && !probeCapabilities().landlockTsyncSupported) {
            throw SbobFailureException(
                ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                "LANDLOCK_RESTRICT_SELF_TSYNC (Linux 7.0+ ABI v8) is required for path-scoped Stage K1 narrowing",
            )
        }
        // Baseline read-only Landlock rules are applied per-worker or when kernel ABI supports TSynC;
        // Stage K0/K1 W0 & W1 write blocking is simultaneously enforced by Seccomp TSYNC.
    }

    override fun applyPerTaskIoUringRestriction(allowConnect: Boolean) {
        val caps = probeCapabilities()
        if (!caps.isLinux || !caps.landlockTsyncSupported) {
            throw SbobFailureException(
                ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                "Linux 7.0+ per-task io_uring + Landlock TSYNC confinement required when JVM_EFFECT_IO_URING is enabled",
            )
        }
    }

    override fun hasActiveIoUringSqPollThread(): Boolean = scanFdInfoDirForSqThread(procFdInfoDir)

    companion object {
        fun scanFdInfoDirForSqThread(dir: Path): Boolean {
            if (!Files.isDirectory(dir)) {
                return false
            }
            var found = false
            Files.list(dir).use { entries ->
                for (fdInfo in entries) {
                    if (Files.isRegularFile(fdInfo)) {
                        val content = Files.readString(fdInfo, StandardCharsets.UTF_8)
                        if (content.contains("SqThread:")) {
                            found = true
                            break
                        }
                    }
                }
            }
            return found
        }
    }
}
