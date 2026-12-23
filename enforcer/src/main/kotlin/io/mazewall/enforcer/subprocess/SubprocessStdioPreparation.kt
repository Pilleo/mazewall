package io.mazewall.enforcer.subprocess

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.ProcessSandboxSpec
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.engine.getFdPairOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.RollbackScope
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.subprocess.Dup2Binding
import io.mazewall.platform.subprocess.MIN_SAFE_CHILD_FD
import io.mazewall.platform.subprocess.STDERR_FD
import io.mazewall.platform.subprocess.configureNonBlockingPipeFd
import io.mazewall.platform.subprocess.duplicateHostFdToSafeSlot
import io.mazewall.platform.subprocess.isHostFdOpen
import io.mazewall.platform.subprocess.normalizeFd
import java.lang.ProcessBuilder.Redirect
import java.nio.file.Path

internal typealias OwnedGenericFd = FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>
internal typealias OwnedPipeFd = FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>
internal typealias OwnedAnyFd = FileDescriptor<*, FdState.Open, FdOwnership.Owned>

internal data class PreparedStdio(
    val bindings: List<Dup2Binding>,
    val childOwnedFds: List<OwnedAnyFd>,
    val parentStdinFd: OwnedPipeFd?,
    val parentStdoutFd: OwnedPipeFd?,
    val parentStderrFd: OwnedPipeFd?,
    val parentProxyFd: OwnedUnixSocketFd? = null,
) {
    fun parentOwnedFds(): List<OwnedAnyFd> = listOfNotNull(parentStdinFd, parentStdoutFd, parentStderrFd, parentProxyFd)

    fun allOwnedFds(): List<OwnedAnyFd> = childOwnedFds + parentOwnedFds()
}

/** Allocates and normalizes stdio pipe/file redirects and optional pre-connected proxy descriptors before `posix_spawn`. */
@OptIn(MazewallExperimental::class)
internal object SubprocessStdioPreparation {
    private const val STDIN_FD = 0
    private const val STDOUT_FD = 1
    private val DEV_NULL_PATH = Path.of("/dev/null")

    fun prepareStdio(
        spec: ProcessSandboxSpec,
        engine: NativeEngine,
        minSafeFd: Int = MIN_SAFE_CHILD_FD,
    ): PreparedStdio =
        ResourceRetirement.transaction {
            val hostStdioOpen = BooleanArray(MIN_SAFE_CHILD_FD) { fdNum -> isHostFdOpen(engine, fdNum) }
            val childOwned = mutableListOf<OwnedAnyFd>()
            val bindings = mutableListOf<Dup2Binding>()
            var parentStdin: OwnedPipeFd? = null
            var parentStdout: OwnedPipeFd? = null
            var parentStderr: OwnedPipeFd? = null
            var parentProxy: OwnedUnixSocketFd? = null

            prepareInputRedirect(spec.stdinRedirect, engine, childOwned, bindings, hostStdioOpen[STDIN_FD], minSafeFd) { parentStdin = it }
            val stdoutSourceFd =
                prepareOutputRedirect(
                    redirect = spec.stdoutRedirect,
                    targetFd = STDOUT_FD,
                    engine = engine,
                    childOwned = childOwned,
                    bindings = bindings,
                    hostTargetOpen = hostStdioOpen[STDOUT_FD],
                    minSafeFd = minSafeFd,
                ) { parentStdout = it }
            if (spec.redirectErrorStream) {
                bindMergedStderr(stdoutSourceFd, engine, childOwned, bindings, minSafeFd)
            } else {
                val _ = prepareOutputRedirect(
                    redirect = spec.stderrRedirect,
                    targetFd = STDERR_FD,
                    engine = engine,
                    childOwned = childOwned,
                    bindings = bindings,
                    hostTargetOpen = hostStdioOpen[STDERR_FD],
                    minSafeFd = minSafeFd,
                ) { parentStderr = it }
            }
            prepareProxy(spec.networkPolicy, engine, minSafeFd)?.let { proxy ->
                val childProxy = bindFd(proxy.childProxyFd, engine.fileSystem)
                val parentProxyBound = proxy.parentProxyFd?.let { bindFd(it, engine.fileSystem) }
                childOwned.add(childProxy)
                bindings.add(proxy.binding)
                parentProxy = parentProxyBound
            }
            PreparedStdio(
                bindings = bindings,
                childOwnedFds = childOwned,
                parentStdinFd = parentStdin,
                parentStdoutFd = parentStdout,
                parentStderrFd = parentStderr,
                parentProxyFd = parentProxy,
            )
        }

    private fun RollbackScope.prepareInputRedirect(
        redirect: Redirect,
        engine: NativeEngine,
        childOwned: MutableList<OwnedAnyFd>,
        bindings: MutableList<Dup2Binding>,
        hostStdinOpen: Boolean,
        minSafeFd: Int,
        onParentPipe: (OwnedPipeFd) -> Unit,
    ) {
        val redirectType: Redirect.Type = redirect.type()
        when (redirectType) {
            Redirect.Type.PIPE -> {
                val (rawReadEnd, rawWriteEnd) = createPipePair(engine)
                val writeEnd = bindFd(rawWriteEnd, engine.fileSystem)
                val readEnd = bindFd(rawReadEnd, engine.fileSystem)
                onParentPipe(writeEnd)
                configureNonBlockingPipeFd(engine, writeEnd)
                val normalizedChild = normalizeFd(engine, readEnd, FileDescriptorRole.Pipe, minSafeFd)
                childOwned.add(normalizedChild)
                bindings.add(Dup2Binding(normalizedChild.value, STDIN_FD))
            }
            Redirect.Type.INHERIT -> {
                if (!hostStdinOpen) {
                    val nullFd = openRedirectFile(engine, DEV_NULL_PATH.toString(), NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC, 0)
                    val normalized = normalizeFd(engine, nullFd, FileDescriptorRole.Generic, minSafeFd)
                    childOwned.add(normalized)
                    bindings.add(Dup2Binding(normalized.value, STDIN_FD))
                }
            }
            Redirect.Type.READ -> {
                val file = requireNotNull(redirect.file()) { "Redirect.Type.READ requires a non-null file" }
                val fileFd = openRedirectFile(engine, file.path, NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC, 0)
                val normalized = normalizeFd(engine, fileFd, FileDescriptorRole.Generic, minSafeFd)
                childOwned.add(normalized)
                bindings.add(Dup2Binding(normalized.value, STDIN_FD))
            }
            Redirect.Type.WRITE, Redirect.Type.APPEND ->
                throw IllegalArgumentException("Unsupported stdin redirect type: $redirectType")
        }
    }

    private fun RollbackScope.prepareOutputRedirect(
        redirect: Redirect,
        targetFd: Int,
        engine: NativeEngine,
        childOwned: MutableList<OwnedAnyFd>,
        bindings: MutableList<Dup2Binding>,
        hostTargetOpen: Boolean,
        minSafeFd: Int,
        onParentPipe: (OwnedPipeFd) -> Unit,
    ): Int? {
        if (redirect == Redirect.DISCARD) {
            val nullFd = openRedirectFile(engine, DEV_NULL_PATH.toString(), NativeConstants.O_WRONLY or NativeConstants.O_CLOEXEC, 0)
            val normalized = normalizeFd(engine, nullFd, FileDescriptorRole.Generic, minSafeFd)
            childOwned.add(normalized)
            bindings.add(Dup2Binding(normalized.value, targetFd))
            return normalized.value
        }
        val redirectType: Redirect.Type = redirect.type()
        return when (redirectType) {
            Redirect.Type.PIPE -> {
                val (rawReadEnd, rawWriteEnd) = createPipePair(engine)
                val readEnd = bindFd(rawReadEnd, engine.fileSystem)
                val writeEnd = bindFd(rawWriteEnd, engine.fileSystem)
                configureNonBlockingPipeFd(engine, readEnd)
                val normalizedChild = normalizeFd(engine, writeEnd, FileDescriptorRole.Pipe, minSafeFd)
                childOwned.add(normalizedChild)
                bindings.add(Dup2Binding(normalizedChild.value, targetFd))
                onParentPipe(readEnd)
                normalizedChild.value
            }
            Redirect.Type.INHERIT -> {
                if (hostTargetOpen) {
                    null
                } else {
                    val nullFd = openRedirectFile(engine, DEV_NULL_PATH.toString(), NativeConstants.O_WRONLY or NativeConstants.O_CLOEXEC, 0)
                    val normalized = normalizeFd(engine, nullFd, FileDescriptorRole.Generic, minSafeFd)
                    childOwned.add(normalized)
                    bindings.add(Dup2Binding(normalized.value, targetFd))
                    normalized.value
                }
            }
            Redirect.Type.WRITE, Redirect.Type.APPEND -> {
                val file = requireNotNull(redirect.file()) { "File redirect requires a non-null file" }
                val modeFlag = if (redirect.type() == Redirect.Type.APPEND) NativeConstants.O_APPEND else NativeConstants.O_TRUNC
                val flags = NativeConstants.O_WRONLY or NativeConstants.O_CREAT or modeFlag or NativeConstants.O_CLOEXEC
                val fileFd = openRedirectFile(engine, file.path, flags, NativeConstants.DEFAULT_FILE_CREATE_MODE)
                val normalized = normalizeFd(engine, fileFd, FileDescriptorRole.Generic, minSafeFd)
                childOwned.add(normalized)
                bindings.add(Dup2Binding(normalized.value, targetFd))
                normalized.value
            }
            Redirect.Type.READ -> throw IllegalArgumentException("Unsupported output redirect type: ${redirect.type()}")
        }
    }

    private fun RollbackScope.bindMergedStderr(
        stdoutSourceFd: Int?,
        engine: NativeEngine,
        childOwned: MutableList<OwnedAnyFd>,
        bindings: MutableList<Dup2Binding>,
        minSafeFd: Int,
    ) {
        if (stdoutSourceFd != null) {
            bindings.add(Dup2Binding(stdoutSourceFd, STDERR_FD))
            return
        }
        val duped = bindFd(duplicateHostFdToSafeSlot(engine, STDOUT_FD, minSafeFd), engine.fileSystem)
        childOwned.add(duped)
        bindings.add(Dup2Binding(duped.value, STDERR_FD))
    }

    private fun createPipePair(engine: NativeEngine): Pair<OwnedPipeFd, OwnedPipeFd> =
        NativeArena.ofConfined().use { arena ->
            val pipeFds = arena.allocate(2L * Int.SIZE_BYTES, Int.SIZE_BYTES.toLong())
            engine.subprocess
                .pipe2(pipeFds, NativeConstants.O_CLOEXEC)
                .getFdPairOrThrow("pipe2", FileDescriptorRole.Pipe)
        }

    private fun openRedirectFile(
        engine: NativeEngine,
        path: String,
        flags: Int,
        mode: Int,
    ): OwnedGenericFd =
        NativeArena.ofConfined().use { arena ->
            val pathSeg = arena.allocateFrom(path)
            engine.fileSystem
                .open(pathSeg, OpenFlags(flags), mode)
                .getFdOrThrow("open($path)", FileDescriptorRole.Generic)
        }
}
