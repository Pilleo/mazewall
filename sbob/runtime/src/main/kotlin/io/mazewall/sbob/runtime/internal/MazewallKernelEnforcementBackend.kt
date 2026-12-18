package io.mazewall.sbob.runtime.internal

import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.ProcessLockdown
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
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
        applyProcessLandlockWriteAllowlist(writablePaths, tsync, denyExecute = false, denyTcpBind = false)
    }

    override fun applyProcessLandlockWriteAllowlist(
        writablePaths: Set<Path>,
        tsync: Boolean,
        denyExecute: Boolean,
        denyTcpBind: Boolean,
    ) {
        if (tsync && !probeCapabilities().landlockTsyncSupported) {
            throw SbobFailureException(
                ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                "LANDLOCK_RESTRICT_SELF_TSYNC (Linux 7.0+ ABI v8) is required for path-scoped Stage K1 narrowing",
            )
        }
        try {
            ProcessLockdown.installWriteAllowlist(
                ProcessLockdown.WriteAllowlistSpec(
                    writablePaths = writablePaths,
                    denyExecute = denyExecute,
                    denyTcpBind = denyTcpBind,
                    tsync = tsync,
                ),
            )
        } catch (ex: UnsupportedKernelFeatureException) {
            failConfinement("Landlock write-allowlist kernel feature unavailable", ex)
        } catch (ex: IllegalStateException) {
            failConfinement("Landlock write-allowlist enforcement failed", ex)
        } catch (ex: IllegalArgumentException) {
            failConfinement("Landlock write-allowlist path configuration invalid", ex)
        } catch (ex: UnsupportedOperationException) {
            failConfinement("Landlock write-allowlist unsupported on host platform", ex)
        }
    }

    override fun applyPerTaskIoUringRestriction(allowConnect: Boolean) {
        throw SbobFailureException(
            ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
            "Per-task io_uring restriction (allowConnect=$allowConnect) is not yet supported; disallow JVM_EFFECT_IO_URING in SBoB policy",
        )
    }

    private fun failConfinement(
        context: String,
        cause: Throwable,
    ): Nothing {
        val detail = cause.message?.let { "$context: $it" } ?: context
        throw SbobFailureException(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, detail, cause = cause)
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
