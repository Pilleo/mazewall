package io.mazewall.ffi.enforcer.internal

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.closeResource
import io.mazewall.platform.lifecycle.OpenFlags
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes

/** A genuine O_PATH acquisition, not a pathname promise. Linux proc metadata is required. */
internal class PreparedPath private constructor(
    val requested: Path,
    val resolved: Path,
    val descriptor: FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership.Owned>,
    val directory: Boolean,
    private val key: Any,
    private val native: NativeEngine,
) : AutoCloseable {
    private var terminalCloseFailure: Throwable? = null

    val identity: String get() = "$requested\u0000$resolved\u0000$key\u0000$directory"

    fun validate() {
        check(descriptor.isLiveForIo()) { "Prepared descriptor has retired: $requested" }
        check(requested.toRealPath() == resolved) { "Prepared symlink resolution changed: $requested" }
        val current = Files.readAttributes(requested, BasicFileAttributes::class.java)
        val pinned = Files.readAttributes(descriptorPath(), BasicFileAttributes::class.java)
        check(current.fileKey() == key && pinned.fileKey() == key && current.isDirectory == directory) {
            "Prepared filesystem object was replaced: $requested"
        }
    }

    fun descriptorPath(): Path = Path.of("/proc/self/fd/${descriptor.value}")

    @Synchronized
    override fun close() {
        terminalCloseFailure?.let { throw it }
        descriptor.closeResource(native.fileSystem) { failure ->
            terminalCloseFailure = failure
        }
    }

    internal class HelperSlot(
        private val capture: io.mazewall.enforcer.internal.execution.HelperSupportCapture,
        private val native: NativeEngine,
        private val path: Path,
    ) {
        private sealed interface SlotState {
            data object NotOpened : SlotState

            class Open(
                val descriptor: FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership.Owned>,
            ) : SlotState

            data object Dispatched : SlotState

            data object Complete : SlotState

            class Unknown(
                val cause: Throwable,
            ) : SlotState
        }

        private var state: SlotState = SlotState.NotOpened

        internal data class CloseFailure(
            val cause: Throwable,
            val newlyDispatched: Boolean,
        )

        fun open(): PreparedPath {
            check(capture.permits(this, native, cleanup = false)) { "Foreign helper support slot" }
            check(state === SlotState.NotOpened)
            val requested = path.toAbsolutePath().normalize()
            val resolved = requested.toRealPath()
            val before = Files.readAttributes(resolved, BasicFileAttributes::class.java)
            require(before.isDirectory || before.isRegularFile) { "Prepared resource must be a regular file or directory: $requested" }
            val identity = checkNotNull(before.fileKey()) { "Filesystem has no stable object identity: $requested" }
            val opened =
                NativeArena.ofConfined().use { arena ->
                    native.fileSystem
                        .open(arena.allocateFrom(resolved.toString()), OpenFlags(NativeConstants.O_PATH or NativeConstants.O_CLOEXEC or NativeConstants.O_NOFOLLOW))
                        .getFdOrThrow("open prepared resource $requested", FileDescriptorRole.OPath)
                }
            state = SlotState.Open(opened)
            return PreparedPath(requested, resolved, opened, before.isDirectory, identity, native).also { it.validate() }
        }

        @Suppress("TooGenericExceptionCaught") // Retain Unknown and original fatal identity after close dispatch.
        fun closeOwned(): CloseFailure? {
            check(capture.permits(this, native, cleanup = true)) { "Foreign helper support cleanup" }
            return when (val current = state) {
                SlotState.NotOpened -> null
                SlotState.Complete -> null
                is SlotState.Unknown -> CloseFailure(current.cause, false)
                SlotState.Dispatched -> error("Helper support close is in progress")
                is SlotState.Open -> {
                    state = SlotState.Dispatched
                    try {
                        native.fileSystem.close(current.descriptor).getOrThrow("close helper support $path")
                        current.descriptor.markClosed()
                        state = SlotState.Complete
                        null
                    } catch (problem: Throwable) {
                        state = SlotState.Unknown(problem)
                        CloseFailure(problem, true)
                    }
                }
            }
        }
    }

    internal class ManagedSlot(
        private val runtime: io.mazewall.enforcer.api.execution.ManagedRuntime,
        private val key: io.mazewall.enforcer.internal.execution.LegacyOwnershipKey,
        private val record: io.mazewall.enforcer.internal.execution.LegacyAcquisition,
        private val capture: io.mazewall.enforcer.internal.execution.PreparedResourceSet.ManagedCapture,
        private val native: NativeEngine,
        private val path: Path,
        private val afterStore: () -> Unit,
    ) {
        private var descriptor: FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership.Owned>? = null
        private var dispatched = false
        private var started = false

        private fun requireOwner(cleanup: Boolean) {
            check(
                io.mazewall.enforcer.internal.execution
                    .matchesManagedPath(runtime, key, record, capture, this, native, cleanup),
            ) { "Foreign managed path slot" }
        }

        fun open(): PreparedPath {
            requireOwner(false)
            check(!started && descriptor == null && !dispatched)
            started = true
            val requested = path.toAbsolutePath().normalize()
            val resolved = requested.toRealPath()
            val before = Files.readAttributes(resolved, BasicFileAttributes::class.java)
            require(before.isDirectory || before.isRegularFile) { "Prepared resource must be a regular file or directory: $requested" }
            val identity = checkNotNull(before.fileKey()) { "Filesystem has no stable object identity: $requested" }
            NativeArena.ofConfined().use { arena ->
                descriptor = native.fileSystem
                    .open(arena.allocateFrom(resolved.toString()), OpenFlags(NativeConstants.O_PATH or NativeConstants.O_CLOEXEC or NativeConstants.O_NOFOLLOW))
                    .getFdOrThrow("open prepared resource $requested", FileDescriptorRole.OPath)
                afterStore()
            }
            val result = PreparedPath(requested, resolved, checkNotNull(descriptor), before.isDirectory, identity, native)
            result.validate()
            return result
        }

        fun closeOwned() {
            requireOwner(true)
            val owned = descriptor ?: return
            check(!dispatched) { "Managed path close already dispatched" }
            dispatched = true
            native.fileSystem.close(owned).getOrThrow("close prepared resource")
            owned.markClosed()
            descriptor = null
        }
    }

    internal class DirectSlot(
        private val owner: io.mazewall.enforcer.internal.execution.DirectResolutionCapture,
        private val native: NativeEngine,
        private val path: Path,
    ) {
        private sealed interface SlotState {
            data object NotOpened : SlotState

            class Open(
                val descriptor: FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership.Owned>,
            ) : SlotState

            data object Dispatched : SlotState

            data object Complete : SlotState

            class Unknown(
                val cause: Throwable,
            ) : SlotState
        }

        internal data class CloseFailure(
            val cause: Throwable,
            val newlyDispatched: Boolean,
        )

        private var state: SlotState = SlotState.NotOpened

        fun open(): PreparedPath {
            check(owner.permits(this, native, false))
            check(state === SlotState.NotOpened)
            val requested = path.toAbsolutePath().normalize()
            val resolved = requested.toRealPath()
            val before = Files.readAttributes(resolved, BasicFileAttributes::class.java)
            require(before.isDirectory || before.isRegularFile)
            val identity = checkNotNull(before.fileKey())
            val opened =
                NativeArena.ofConfined().use { arena ->
                    native.fileSystem
                        .open(arena.allocateFrom(resolved.toString()), OpenFlags(NativeConstants.O_PATH or NativeConstants.O_CLOEXEC or NativeConstants.O_NOFOLLOW))
                        .getFdOrThrow("open prepared resource $requested", FileDescriptorRole.OPath)
                }
            state = SlotState.Open(opened)
            return PreparedPath(requested, resolved, opened, before.isDirectory, identity, native).also { it.validate() }
        }

        @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: Retain Unknown and original fatal identity after close dispatch.
        fun closeOwned(): CloseFailure? {
            check(owner.permits(this, native, true))
            return when (val current = state) {
                SlotState.NotOpened -> null
                SlotState.Complete -> null
                is SlotState.Unknown -> CloseFailure(current.cause, newlyDispatched = false)
                SlotState.Dispatched -> error("Direct slot close is in progress")
                is SlotState.Open -> {
                    state = SlotState.Dispatched
                    try {
                        native.fileSystem.close(current.descriptor).getOrThrow("close prepared resource")
                        current.descriptor.markClosed()
                        state = SlotState.Complete
                        null
                    } catch (problem: Throwable) {
                        state = SlotState.Unknown(problem)
                        CloseFailure(problem, newlyDispatched = true)
                    }
                }
            }
        }
    }

    companion object {
        fun open(
            path: Path,
            native: NativeEngine,
        ): PreparedPath {
            val requested = path.toAbsolutePath().normalize()
            val resolved = requested.toRealPath()
            val before = Files.readAttributes(resolved, BasicFileAttributes::class.java)
            require(before.isDirectory || before.isRegularFile) { "Prepared resource must be a regular file or directory: $requested" }
            val key = checkNotNull(before.fileKey()) { "Filesystem has no stable object identity: $requested" }
            val descriptor = NativeArena.ofConfined().use { arena ->
                native.fileSystem
                    .open(arena.allocateFrom(resolved.toString()), OpenFlags(NativeConstants.O_PATH or NativeConstants.O_CLOEXEC or NativeConstants.O_NOFOLLOW))
                    .getFdOrThrow("open prepared resource $requested", FileDescriptorRole.OPath)
            }
            val result = PreparedPath(requested, resolved, descriptor, before.isDirectory, key, native)
            return ResourceRetirement.runWithRollback({
                result.validate()
                result
            }, { result.close() })
        }
    }
}
