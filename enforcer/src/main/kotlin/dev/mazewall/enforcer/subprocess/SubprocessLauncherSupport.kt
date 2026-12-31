@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.ContainmentChildLaunch
import dev.mazewall.enforcer.api.ProcessSandboxSpec
import dev.mazewall.enforcer.api.SandboxedProcess
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.enforcer.api.UnsupportedPlatformException
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.subprocess.Dup2Binding
import dev.mazewall.platform.subprocess.ElfLinkage
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import dev.mazewall.platform.subprocess.SubprocessPipeInputStream
import dev.mazewall.platform.subprocess.SubprocessPipeOutputStream
import dev.mazewall.platform.subprocess.SubprocessReaper
import dev.mazewall.platform.subprocess.SubprocessSocketChannel
import dev.mazewall.platform.subprocess.normalizeChildStdioFd
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.file.Path

internal object SubprocessLauncherSupport {
    private const val MIN_LANDLOCK_ABI = 1
    private const val INHERITED_CHILD_FD3 = 3
    private const val INHERITED_FD3_MIN_UNRESERVED = 4

    fun prepareLandlockOnlyPrerequisites(
        spec: ProcessSandboxSpec,
        engine: NativeEngine,
        isLinux: Boolean,
        landlockAbiProvider: () -> Int,
        inheritedFd3: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?,
    ): Triple<Int, Path, LinkedHashMap<Path, ElfLinkage>> {
        if (!isLinux) {
            throw UnsupportedPlatformException("Portal worker pre-exec Landlock requires Linux.")
        }
        if (inheritedFd3 != null) {
            require(inheritedFd3.isLiveForIo()) { "inheritedFd3 must be an open owned UnixSocket descriptor" }
            require(spec.networkPolicy !is dev.mazewall.enforcer.api.ProcessNetworkPolicy.PreConnectedProxy) {
                "inheritedFd3 cannot be combined with PreConnectedProxy"
            }
        }
        val landlockAbi = verifyLandlockOnlyPrerequisites(engine, landlockAbiProvider)
        ContainmentChildLaunch.requireUnfiltered("Portal worker")
        return Triple(landlockAbi, SubprocessLauncher.resolveWorkingDirectory(spec.workingDir), SubprocessLauncher.parseExecutableLinkages(spec))
    }

    fun landlockOnlyMinUnreservedFd(
        spec: ProcessSandboxSpec,
        inheritedFd3: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?,
    ): Int {
        val base = minUnreservedFdFor(spec.networkPolicy)
        return if (inheritedFd3 != null) maxOf(base, INHERITED_FD3_MIN_UNRESERVED) else base
    }

    fun prepareLandlockOnlyStdio(
        spec: ProcessSandboxSpec,
        engine: NativeEngine,
        inheritedFd3: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?,
    ): Pair<PreparedStdio, Boolean> {
        val minUnreservedFd = landlockOnlyMinUnreservedFd(spec, inheritedFd3)
        val baseStdio = SubprocessLauncher.prepareStdio(spec, engine, minUnreservedFd)
        if (inheritedFd3 == null) return baseStdio to false
        val normalizedFd3 =
            ResourceRetirement.runWithRollback(
                action = { normalizeChildStdioFd(engine, inheritedFd3, FileDescriptorRole.UnixSocket, minUnreservedFd) },
                rollback = { SubprocessLauncher.closeDescriptorsQuietly(engine, baseStdio.allOwnedFds()) },
            )
        val merged =
            baseStdio.copy(
                bindings = baseStdio.bindings + Dup2Binding(normalizedFd3.value, INHERITED_CHILD_FD3),
                childOwnedFds = baseStdio.childOwnedFds + normalizedFd3,
            )
        return merged to true
    }

    private fun verifyLandlockOnlyPrerequisites(
        engine: NativeEngine,
        landlockAbiProvider: () -> Int,
    ): Int {
        val caps = engine.subprocess.spawnCapabilities()
        if (!caps.hasAddChdirNp) {
            throw UnsupportedKernelFeatureException(
                "posix_spawn_file_actions_addchdir_np is required for Portal worker pre-exec Landlock",
            )
        }
        val landlockAbi = landlockAbiProvider()
        if (landlockAbi < MIN_LANDLOCK_ABI) {
            throw UnsupportedKernelFeatureException(
                "Landlock LSM ABI v1+ is required for Portal worker pre-exec Landlock (current ABI v$landlockAbi)",
            )
        }
        return landlockAbi
    }

    fun wrapSpawnedProcess(
        engine: NativeEngine,
        poller: SubprocessEpollPoller,
        stdio: PreparedStdio,
        childPid: Int,
        cgroupScope: SubprocessCgroupScope? = null,
    ): SandboxedProcess {
        val reaper =
            ResourceRetirement.runWithFailureRollback(
                action = { SubprocessReaper.attach(engine, poller, childPid) },
                rollback = {
                    attempt {
                        val _ = engine.process.kill(childPid, NativeConstants.SIGKILL)
                    }
                    attempt {
                        ProcessHandle.of(childPid.toLong()).ifPresent { it.destroyForcibly() }
                    }
                    attempt { SubprocessLauncher.closeDescriptorsQuietly(engine, stdio.parentOwnedFds()) }
                },
            )
        var stdinStream: OutputStream? = null
        var stdoutStream: InputStream? = null
        var stderrStream: InputStream? = null
        var proxyChannel: RealSubprocessChannel? = null
        return ResourceRetirement.runWithFailureRollback(
            action = {
                val createdStdin: OutputStream =
                    stdio.parentStdinFd?.let { SubprocessPipeOutputStream(engine, poller, it) }
                        ?: OutputStream.nullOutputStream()
                stdinStream = createdStdin
                val createdStdout: InputStream =
                    stdio.parentStdoutFd?.let { SubprocessPipeInputStream(engine, poller, it) }
                        ?: InputStream.nullInputStream()
                stdoutStream = createdStdout
                val createdStderr: InputStream =
                    stdio.parentStderrFd?.let { SubprocessPipeInputStream(engine, poller, it) }
                        ?: InputStream.nullInputStream()
                stderrStream = createdStderr
                val createdProxy =
                    stdio.parentProxyFd?.let { RealSubprocessChannel(SubprocessSocketChannel(engine, poller, it)) }
                proxyChannel = createdProxy
                RealSandboxedProcess(reaper, createdStdin, createdStdout, createdStderr, createdProxy, cgroupScope)
            },
            rollback = {
                attempt { reaper.destroyForcibly() }
                stdinStream?.let { stream -> attempt { stream.close() } }
                stdoutStream?.let { stream -> attempt { stream.close() } }
                stderrStream?.let { stream -> attempt { stream.close() } }
                proxyChannel?.let { channel -> attempt { channel.close() } }
                stdio.parentOwnedFds().forEach { fd ->
                    if (fd.isLiveForIo()) attempt { fd.close(engine.fileSystem) }
                }
            },
        )
    }

    fun closeDescriptorsQuietly(
        engine: NativeEngine,
        fds: List<OwnedAnyFd>,
    ) {
        runAllCleanups(
            fds.map { fd ->
                {
                    if (fd.isLiveForIo()) {
                        fd.close(engine.fileSystem)
                    }
                }
            },
        )
    }

    fun runAllCleanups(actions: List<() -> Unit>) {
        val retirement = ResourceRetirement()
        actions.forEach(retirement::attempt)
        retirement.finish()
    }

    fun rethrowSpawnFailure(failure: Throwable): Nothing =
        when (failure) {
            is IOException -> throw failure
            is RuntimeException -> throw failure
            is Error -> throw failure
            else -> throw IOException("Failed to spawn sandboxed process: ${failure.message ?: failure.javaClass.simpleName}", failure)
        }
}
