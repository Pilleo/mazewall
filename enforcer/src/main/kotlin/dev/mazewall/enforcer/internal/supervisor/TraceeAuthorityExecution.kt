package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.fd.use
import dev.mazewall.platform.lifecycle.NewFdFlags
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.lifecycle.SyscallNumber
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.lifecycle.isUnder
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.platform.seccomp.SupervisedKind
import dev.mazewall.platform.seccomp.SupervisedSyscall
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import java.nio.file.Path

/** Helper-only native execution against captured capabilities and the reactor's explicit route decision. */
internal class TraceeAuthorityExecution(
    private val engine: NativeEngine,
    private val authority: TraceeProcAuthority,
    private val notification: SeccompNotification,
    roots: List<String>,
) {
    private val arch = Arch.fromAudit(notification.arch)
    private val syscall = SupervisedSyscall.parse(arch, SyscallNumber(notification.nr))
    private val kind = syscall.kind
    private val bypass = roots.map(Path::of)
    private var capturedArguments: SyscallArguments? = null

    private data class ResolvedOpen(
        val target: Path,
        val relativeFromPinned: String,
    )

    private var pinnedBypassTarget: Pair<Path, Path>? = null
    private var resolvedOpen: ResolvedOpen? = null
    private val arguments: SyscallArguments get() = checkNotNull(capturedArguments)

    context(arena: NativeArena)
    fun prepare(): TraceeAuthoritySnapshot {
        capturedArguments = SupervisorArgumentExtractor.extract(
            notification.nr,
            Tid(notification.pid),
            notification.args,
            arch,
            readString = { _, address -> readPath(address) },
            readBytes = { _, address, length -> authority.read(address, length) },
        )
        val resolved = if (kind is SupervisedKind.Open && arguments.pathStr != null) resolve(checkNotNull(arguments.pathStr)) else null
        resolvedOpen = resolved
        val resolvedPath = resolved?.target
        if (kind is SupervisedKind.Exec && !arguments.pathStr.isNullOrEmpty()) {
            val _ = authority.directory(arguments.dirfd, checkNotNull(arguments.pathStr).startsWith('/'))
        }
        val route = when (kind) {
            is SupervisedKind.Open -> {
                val openFlags = SupervisorNotificationRouter.extractOpenFlags(notification.nr, notification.args, arguments.openHow, arch)
                val readOnlyEligible = openFlags != null && SupervisorNotificationRouter.isReadOnlyBypassEligible(openFlags, arch)
                val matchedRoot = if (resolvedPath != null && readOnlyEligible) bypass.firstOrNull { isUnder(resolvedPath, it) } else null
                when {
                    resolvedPath == null -> SupervisorRoute.Abort(NativeConstants.EPERM, "unresolved open path")
                    matchedRoot != null -> {
                        pinnedBypassTarget = matchedRoot.toRealPath() to resolvedPath
                        SupervisorRoute.InjectFd
                    }
                    else -> SupervisorRoute.AskJvm
                }
            }
            is SupervisedKind.Exec, is SupervisedKind.Spawn, is SupervisedKind.Connect, is SupervisedKind.Accept -> SupervisorRoute.AskJvm
            is SupervisedKind.Unknown -> SupervisorRoute.Abort(NativeConstants.EPERM, "unsupported supervised operation")
        }
        return TraceeAuthoritySnapshot(authority.ppid, arguments.pathStr, resolvedPath?.toString(), route, arguments.sockaddrBytes)
    }

    /** Parent-stack authorization is independent of pathname readability; execution is not. */
    context(arena: NativeArena)
    private fun readPath(address: Long): String? =
        try {
            authority.readPath(address)
        } catch (failure: TraceeAuthorityFailure) {
            if (kind !is SupervisedKind.Exec) throw failure
            null
        }

    context(arena: NativeArena)
    private fun resolve(path: String): ResolvedOpen? {
        val absolute = path.startsWith('/')
        val directory = authority.directory(arguments.dirfd, absolute)
        val base = Path.of("/proc/self/fd/${directory.handle.value}").toRealPath()
        val candidate = base.resolve(if (absolute) path.trimStart('/') else path)
        return when (val resolution = BypassPaths.resolveForPolicy(candidate)) {
            is BypassPaths.PathResolution.Resolved ->
                resolution.path
                    .takeIf { isUnder(it, base) }
                    ?.let { target -> ResolvedOpen(target, base.relativize(target).toString().ifEmpty { "." }) }
            is BypassPaths.PathResolution.Missing,
            is BypassPaths.PathResolution.Unsafe,
            -> null
        }
    }

    context(arena: NativeArena)
    fun execute(decision: TraceeAuthorityDecision): SupervisorReplyEffect =
        when (val route = decision.route) {
        is SupervisorRoute.Abort -> SupervisorReplyEffect.Error(route.errno)
        SupervisorRoute.Continue ->
            if (kind is SupervisedKind.Spawn || kind is SupervisedKind.Accept) {
                SupervisorReplyEffect.Continue
            } else {
                SupervisorReplyEffect.Error()
            }
        SupervisorRoute.AskJvm -> SupervisorReplyEffect.Error()
        // accept(2) must execute in the tracee so the kernel, under the original
        // task identity, copies peer output and enforces writable-page semantics.
        SupervisorRoute.InjectFd -> if (kind is SupervisedKind.Accept) SupervisorReplyEffect.Continue else inject()
    }

    context(arena: NativeArena)
    private fun inject(): SupervisorReplyEffect =
        when (val plan = SupervisorInjectionPlan.create(notification.nr, arch, notification.args, arguments)) {
        is SupervisorInjectionPlan.Deny -> SupervisorReplyEffect.Error(plan.errno)
        is SupervisorInjectionPlan.Open -> {
            val open = SupervisorOpenPlan.create(plan.request)
            val pinned = pinnedBypassTarget
            val result =
                if (pinned != null) {
                    openPinnedBypass(pinned.first, pinned.second, open.flags, open.mode)
                } else {
                    openAt(open.path, open.flags, open.mode, open.resolve)
                }
            descriptorEffect(result, NewFdFlags.forOpen(OpenFlags(open.flags.toInt())))
        }
        is SupervisorInjectionPlan.Connect -> authority.import(notification.args[0].toInt()).retireAfter { socket ->
            when (val result = SocketOperationExecutor(engine).execute(SocketOperation.Connect(plan.sockaddr), socket)) {
                SocketHelperResult.Connected -> SupervisorReplyEffect.Value(0)
                is SocketHelperResult.Failed -> SupervisorReplyEffect.Error(result.errno)
                is SocketHelperResult.Opened, is SocketHelperResult.Accepted, is SocketHelperResult.Authority -> {
                    result.dispose()
                    error("Unexpected connect result")
                }
            }
        }
        SupervisorInjectionPlan.Accept -> accept()
    }

    context(arena: NativeArena)
    private fun accept(): SupervisorReplyEffect {
        // process_vm_writev has no pidfd variant. /proc/mem instead forces writes through
        // read-only mappings, changing accept's EFAULT semantics. Do neither implicitly.
        if (notification.args[1] != 0L) {
            return SupervisorReplyEffect.UnsupportedAuthority(UnsupportedTraceeAuthority.AcceptPeerMemory)
        }
        val flags = if (notification.nr == arch[Syscall.ACCEPT4]) notification.args[3].toInt() else 0
        return authority.import(notification.args[0].toInt()).retireAfter { socket ->
            when (val result = SocketOperationExecutor(engine).execute(SocketOperation.Accept(flags), socket)) {
                is SocketHelperResult.Failed -> SupervisorReplyEffect.Error(result.errno)
                is SocketHelperResult.Accepted -> SupervisorReplyEffect.AddFdAndReply(result.descriptor, NewFdFlags.forAccept(flags))
                SocketHelperResult.Connected, is SocketHelperResult.Opened, is SocketHelperResult.Authority -> {
                    result.dispose()
                    error("Unexpected accept result")
                }
            }
        }
    }

    context(arena: NativeArena)
    private fun openAt(
        path: String,
        flags: Long,
        mode: Long,
        resolve: Long,
    ): SupervisorDescriptorResult {
        val absolute = path.startsWith('/')
        // Retain the existing openat2 BENEATH rejection for an absolute input.
        if (absolute && resolve and NativeConstants.RESOLVE_BENEATH != 0L) return SupervisorDescriptorResult.Denied(NativeConstants.EXDEV)
        val directory = authority.directory(arguments.dirfd, absolute)
        val how = arena.allocate(Layouts.OPEN_HOW_SIZE)
        how.writeLong(Layouts.OPEN_HOW_FLAGS_OFFSET, flags)
        how.writeLong(Layouts.OPEN_HOW_MODE_OFFSET, mode)
        val confinement = if (absolute) NativeConstants.RESOLVE_IN_ROOT else NativeConstants.RESOLVE_BENEATH
        val openTarget = resolvedOpen?.relativeFromPinned ?: path
        val noSymlinks = if (resolvedOpen != null) NativeConstants.RESOLVE_NO_SYMLINKS else 0L
        how.writeLong(Layouts.OPEN_HOW_RESOLVE_OFFSET, resolve or confinement or noSymlinks)
        return SupervisorDescriptorResult.from(engine.fileSystem.openat2(directory.handle, arena.allocateFrom(openTarget), how, Layouts.OPEN_HOW_SIZE), engine)
    }

    context(arena: NativeArena)
    private fun openPinnedBypass(
        canonicalRoot: Path,
        canonicalTarget: Path,
        flags: Long,
        mode: Long,
    ): SupervisorDescriptorResult {
        val isExactFileRoot =
            canonicalRoot == canonicalTarget &&
                !java.nio.file.Files
                    .isDirectory(canonicalRoot, java.nio.file.LinkOption.NOFOLLOW_LINKS)
        val pinnedDir = if (isExactFileRoot) canonicalRoot.parent else canonicalRoot
        val relative =
            if (isExactFileRoot) {
                canonicalRoot.fileName.toString()
            } else {
                canonicalRoot.relativize(canonicalTarget).toString().ifEmpty { "." }
            }
        return when {
            !SupervisorNotificationRouter.isReadOnlyBypassEligible(flags, arch) -> SupervisorDescriptorResult.Denied(NativeConstants.EPERM)
            pinnedDir == null -> SupervisorDescriptorResult.Denied(NativeConstants.EPERM)
            else -> openRelativeUnderPinnedDir(pinnedDir, relative, flags, mode)
        }
    }

    context(arena: NativeArena)
    private fun openRelativeUnderPinnedDir(
        pinnedDir: Path,
        relative: String,
        flags: Long,
        mode: Long,
    ): SupervisorDescriptorResult {
        val rootFlags = OpenFlags(NativeConstants.O_PATH or NativeConstants.O_DIRECTORY or NativeConstants.O_NOFOLLOW or NativeConstants.O_CLOEXEC)
        return when (val rootOpen = engine.fileSystem.open(arena.allocateFrom(pinnedDir.toString()), rootFlags)) {
            is dev.mazewall.platform.engine.LinuxNative.SyscallResult.Error -> SupervisorDescriptorResult.Denied(rootOpen.errno)
            is dev.mazewall.platform.engine.LinuxNative.SyscallResult.Success -> {
                val rootFd = rootOpen.getFdOrThrow("open pinned bypass root $pinnedDir", FileDescriptorRole.OPath)
                rootFd.use(engine.fileSystem) { dir ->
                    val how = arena.allocate(Layouts.OPEN_HOW_SIZE)
                    how.writeLong(Layouts.OPEN_HOW_FLAGS_OFFSET, flags)
                    how.writeLong(Layouts.OPEN_HOW_MODE_OFFSET, mode)
                    how.writeLong(Layouts.OPEN_HOW_RESOLVE_OFFSET, NativeConstants.RESOLVE_BENEATH or NativeConstants.RESOLVE_NO_SYMLINKS)
                    SupervisorDescriptorResult.from(engine.fileSystem.openat2(dir, arena.allocateFrom(relative), how, Layouts.OPEN_HOW_SIZE), engine)
                }
            }
        }
    }

    private fun descriptorEffect(
        result: SupervisorDescriptorResult,
        flags: NewFdFlags,
    ): SupervisorReplyEffect =
        when (result) {
        is SupervisorDescriptorResult.Denied -> SupervisorReplyEffect.Error(result.errno)
        is SupervisorDescriptorResult.Opened -> SupervisorReplyEffect.AddFdAndReply(result.descriptor, flags)
    }
}
