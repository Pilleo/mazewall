package dev.mazewall.sbob.runtime.internal

import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.KernelFeatureMatrix
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.ProcessLockdown
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.platform.MazewallException
import dev.mazewall.sbob.runtime.KernelEnforcementBackend
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Default live Linux Mazewall backend bridging `:sbob:runtime` onto `:enforcer` process
 * confinement primitives and `/proc/self/fdinfo` diagnostics.
 */
internal class MazewallKernelEnforcementBackend(
    private val procFdInfoDir: Path = Path.of("/proc/self/fdinfo"),
) : KernelEnforcementBackend {
    override fun probeCapabilities(): KernelFeatureMatrix {
        val diag = Platform.diagnose()
        return if (diag.isLinux) {
            diag.features
        } else {
            KernelFeatureMatrix(
                seccompSupported = false,
                seccompTsyncSupported = false,
                seccompUserNotifSupported = false,
                landlockAbiVersion = 0,
            )
        }
    }

    override fun installProcessSeccomp(policy: Policy<PolicyScope.ProcessWideSafe, Uncompiled>) {
        try {
            val receipt = ContainedExecutors.installOnProcess(policy)
            val _ = receipt.requireInstalled()
        } catch (ex: UnsupportedKernelFeatureException) {
            failConfinement("Process Seccomp kernel feature unavailable", ex)
        } catch (ex: MazewallException) {
            failConfinement("Process Seccomp confinement failed", ex)
        } catch (ex: IllegalStateException) {
            failConfinement("Process Seccomp confinement failed", ex)
        } catch (ex: IllegalArgumentException) {
            failConfinement("Process Seccomp policy invalid", ex)
        } catch (ex: UnsupportedOperationException) {
            failConfinement("Process Seccomp unsupported on host platform", ex)
        }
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
            val _ =
                ProcessLockdown
                    .builder(ProcessLockdown.Preset.MAZEWALL)
                    .allowWritesOnlyUnder(writablePaths)
                    .apply {
                        if (denyExecute) denyExecute()
                        if (denyTcpBind) denyTcpBind()
                        landlockScope(
                            if (tsync) {
                                ProcessLockdown.LandlockProcessScope.PROCESS_WIDE_TSYNC
                            } else {
                                ProcessLockdown.LandlockProcessScope.CALLING_THREAD_ONLY
                            },
                        )
                    }.install()
        } catch (ex: UnsupportedKernelFeatureException) {
            failConfinement("Landlock write-allowlist kernel feature unavailable", ex)
        } catch (ex: MazewallException) {
            failConfinement("Landlock write-allowlist enforcement failed", ex)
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
                throw SbobFailureException(
                    ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                    "Cannot inspect fdinfo directory '$dir' for active IORING_SETUP_SQPOLL threads",
                )
            }
            return try {
                Files.list(dir).use { entries ->
                    entries.anyMatch { fdInfo -> readRegularFileOrNull(fdInfo)?.contains("SqThread:") == true }
                }
            } catch (ioe: IOException) {
                throw SbobFailureException(
                    ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                    "Failed inspecting fdinfo directory '$dir' for active IORING_SETUP_SQPOLL threads: ${ioe.message.orEmpty()}",
                    cause = ioe,
                )
            }
        }

        private fun readRegularFileOrNull(fdInfo: Path): String? =
            if (!Files.isRegularFile(fdInfo, LinkOption.NOFOLLOW_LINKS)) {
                null
            } else {
                try {
                    Files.readString(fdInfo, StandardCharsets.UTF_8)
                } catch (_: NoSuchFileException) {
                    // Ephemeral FD closed concurrently by another JVM thread.
                    null
                }
            }
    }
}
