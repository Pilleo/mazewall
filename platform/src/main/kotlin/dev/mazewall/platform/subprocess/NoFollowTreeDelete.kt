package dev.mazewall.platform.subprocess

import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.io.IOException
import java.nio.file.AccessDeniedException
import java.nio.file.DirectoryIteratorException
import java.nio.file.DirectoryNotEmptyException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.FileSystemException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.SecureDirectoryStream
import java.nio.file.attribute.BasicFileAttributeView
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFileAttributes
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.UserPrincipal
import java.util.EnumSet

/**
 * Deletes a directory tree iteratively without following symbolic links while bounding
 * both JVM stack depth (`O(1)`) and open directory file descriptors (`<= MAX_OPEN_DEPTH + 2`).
 *
 * Symlinks encountered during traversal are unlinked directly without descending into their
 * targets. Owner-owned non-symlink subdirectories missing owner `rwx` permissions (for example,
 * hostile `mkdir(0000)` trees inside an ephemeral scratch directory) are restored to `0700`
 * before descent or hoisting. Subtrees deeper than [MAX_OPEN_DEPTH] (or approaching Linux
 * `PATH_MAX`) are hoisted to the root directory via O(1) `renameat` (`SecureDirectoryStream.move`)
 * and processed iteratively from a dedicated hoisted queue.
 */
@MazewallInternal
public object NoFollowTreeDelete {
    internal const val MAX_OPEN_DEPTH: Int = 64
    private const val MAX_SAFE_PATH_BYTES: Int = 3072
    private const val MAX_HOIST_ATTEMPTS: Int = 1_000_000
    private const val HOIST_PREFIX: String = ".mz-hoist-"
    private val PROC_SELF: Path = Path.of("/proc/self")
    private val OWNER_RWX: Set<PosixFilePermission> =
        EnumSet.of(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE,
            PosixFilePermission.OWNER_EXECUTE,
        )

    private class SecureFrame(
        val stream: SecureDirectoryStream<Path>,
        val iterator: Iterator<Path>,
        val path: Path,
        val nameInParent: Path?,
        val ownsStream: Boolean,
    )

    private class SecureWalkContext(
        val root: Path,
        val rootStream: SecureDirectoryStream<Path>,
        val expectedOwner: UserPrincipal?,
    ) {
        val stack: ArrayDeque<SecureFrame> = ArrayDeque()
        val hoistedQueue: ArrayDeque<Path> = ArrayDeque()
        val hoistedNames: MutableSet<Path> = HashSet()
        var nextHoistSeq: Long = 0L
        var firstFailure: IOException? = null

        fun recordFailure(failure: IOException) {
            val existing = firstFailure
            if (existing == null) {
                firstFailure = failure
            } else if (existing !== failure) {
                existing.addSuppressed(failure)
            }
        }
    }

    private class FallbackFrame(
        val path: Path,
        var expanded: Boolean = false,
    )

    public fun deleteRecursively(root: Path) {
        val rootAttrs = readBasicAttributesNoFollow(root) ?: return
        if (rootAttrs.isSymbolicLink || !rootAttrs.isDirectory) {
            deleteLeafIfExists(root)
            return
        }
        val expectedOwner = currentUserPrincipal(root)
        ensurePathDirectoryAccessible(root, expectedOwner)
        deleteDirectoryRoot(root, expectedOwner)
    }

    private fun deleteDirectoryRoot(
        root: Path,
        expectedOwner: UserPrincipal?,
    ) {
        var usedFallback = false
        var vanished = false
        var firstFailure: IOException? = null
        try {
            Files.newDirectoryStream(root).use { stream ->
                if (stream is SecureDirectoryStream<Path>) {
                    firstFailure = deleteWithSecureStream(root, stream, expectedOwner)
                } else {
                    usedFallback = true
                }
            }
        } catch (_: NoSuchFileException) {
            vanished = true
        } catch (failure: IOException) {
            firstFailure = if (firstFailure == null) failure else firstFailure.also { it.addSuppressed(failure) }
        }
        if (vanished) return
        if (usedFallback) {
            deleteRecursivelyFallback(root, expectedOwner)
            return
        }
        firstFailure = recordIoFailure(firstFailure) { deleteLeafIfExists(root) }
        if (firstFailure != null) throw firstFailure
    }

    internal fun deleteWithSecureStream(
        root: Path,
        rootStream: SecureDirectoryStream<Path>,
        expectedOwner: UserPrincipal? = currentUserPrincipal(root),
    ): IOException? {
        val ctx = SecureWalkContext(root, rootStream, expectedOwner)
        ctx.stack.addLast(
            SecureFrame(
                stream = rootStream,
                iterator = rootStream.iterator(),
                path = root,
                nameInParent = null,
                ownsStream = false,
            ),
        )
        ResourceRetirement.runWithCleanup(
            action = { drainSecureStack(ctx) },
            cleanup = {
                while (ctx.stack.isNotEmpty()) {
                    val frame = ctx.stack.removeLast()
                    if (frame.ownsStream) {
                        attempt { frame.stream.close() }
                    }
                }
            },
        )
        return ctx.firstFailure
    }

    private fun drainSecureStack(ctx: SecureWalkContext) {
        while (ctx.stack.isNotEmpty()) {
            val frame = ctx.stack.last()
            val nextEntry = nextEntryOrNull(ctx, frame)
            when {
                nextEntry != null -> processSecureEntry(ctx, frame, nextEntry)
                !frame.ownsStream && ctx.hoistedQueue.isNotEmpty() -> {
                    val hoistedName = ctx.hoistedQueue.removeFirst()
                    ctx.hoistedNames.remove(hoistedName)
                    processSecureEntry(ctx, frame, hoistedName)
                }
                else -> popAndDeleteFrame(ctx)
            }
        }
    }

    private fun nextEntryOrNull(
        ctx: SecureWalkContext,
        frame: SecureFrame,
    ): Path? {
        var found: Path? = null
        try {
            while (found == null && frame.iterator.hasNext()) {
                val name = frame.iterator.next().fileName
                if (frame.ownsStream || name !in ctx.hoistedNames) {
                    found = name
                }
            }
        } catch (failure: DirectoryIteratorException) {
            ctx.recordFailure(failure.cause ?: IOException("Directory iteration failed under ${frame.path}", failure))
        }
        return found
    }

    private fun processSecureEntry(
        ctx: SecureWalkContext,
        frame: SecureFrame,
        childName: Path,
    ) {
        val entryInfo = inspectSecureEntry(ctx, frame, childName) ?: return
        if (entryInfo.isSymbolicLink || !entryInfo.isDirectory) {
            try {
                frame.stream.deleteFile(childName)
            } catch (_: NoSuchFileException) {
                // Already removed concurrently.
            } catch (failure: IOException) {
                ctx.recordFailure(failure)
            }
            return
        }
        handleSecureSubdirectory(ctx, frame, childName, entryInfo)
    }

    private fun inspectSecureEntry(
        ctx: SecureWalkContext,
        frame: SecureFrame,
        childName: Path,
    ): BasicFileAttributes? =
        try {
            val posixView = frame.stream.getFileAttributeView(childName, PosixFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS)
            if (posixView != null) {
                posixView.readAttributes()
            } else {
                frame.stream.getFileAttributeView(childName, BasicFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS).readAttributes()
            }
        } catch (_: NoSuchFileException) {
            null
        } catch (failure: IOException) {
            ctx.recordFailure(failure)
            null
        }

    private fun handleSecureSubdirectory(
        ctx: SecureWalkContext,
        frame: SecureFrame,
        childName: Path,
        attrs: BasicFileAttributes,
    ) {
        val childPath = frame.path.resolve(childName)
        if (attrs is PosixFileAttributes && !attrs.permissions().containsAll(OWNER_RWX)) {
            restoreOwnerRwxIfOwned(frame.stream, childName, childPath, attrs, ctx.expectedOwner)
        }
        val pathTooLong = childPath.toString().toByteArray(Charsets.UTF_8).size >= MAX_SAFE_PATH_BYTES
        if (frame.ownsStream && (ctx.stack.size >= MAX_OPEN_DEPTH || pathTooLong)) {
            hoistSubdirectory(ctx, frame.stream, childName, childPath, attrs)
        } else {
            pushChildDirectoryFrame(ctx, frame.stream, childName, childPath, attrs)
        }
    }

    private fun hoistSubdirectory(
        ctx: SecureWalkContext,
        frameStream: SecureDirectoryStream<Path>,
        childName: Path,
        childPath: Path,
        attrs: BasicFileAttributes,
    ) {
        try {
            val hoistedName = hoistToRoot(frameStream, childName, ctx)
            ctx.hoistedQueue.addLast(hoistedName)
            ctx.hoistedNames.add(hoistedName)
        } catch (_: NoSuchFileException) {
            return
        } catch (denied: AccessDeniedException) {
            restoreOwnerRwxIfOwned(frameStream, childName, childPath, attrs, ctx.expectedOwner)
            retryHoistSubdirectory(ctx, frameStream, childName, denied)
        } catch (failure: IOException) {
            ctx.recordFailure(failure)
        }
    }

    private fun retryHoistSubdirectory(
        ctx: SecureWalkContext,
        frameStream: SecureDirectoryStream<Path>,
        childName: Path,
        initialDenied: AccessDeniedException,
    ) {
        try {
            val hoistedName = hoistToRoot(frameStream, childName, ctx)
            ctx.hoistedQueue.addLast(hoistedName)
            ctx.hoistedNames.add(hoistedName)
        } catch (_: NoSuchFileException) {
            // Already removed concurrently.
        } catch (retryFailure: IOException) {
            retryFailure.addSuppressed(initialDenied)
            ctx.recordFailure(retryFailure)
        }
    }

    private fun hoistToRoot(
        frameStream: SecureDirectoryStream<Path>,
        childName: Path,
        ctx: SecureWalkContext,
    ): Path {
        var hoisted: Path? = null
        var attempts = 0
        while (hoisted == null && attempts < MAX_HOIST_ATTEMPTS) {
            attempts++
            val candidate = Path.of("$HOIST_PREFIX${ctx.nextHoistSeq++}")
            if (tryMoveToRoot(frameStream, childName, ctx.rootStream, candidate)) {
                hoisted = candidate
            }
        }
        return hoisted ?: throw IOException("Exceeded hoist collision limit ($MAX_HOIST_ATTEMPTS) while cleaning ${ctx.root}")
    }

    private fun tryMoveToRoot(
        frameStream: SecureDirectoryStream<Path>,
        childName: Path,
        rootStream: SecureDirectoryStream<Path>,
        candidate: Path,
    ): Boolean {
        if (entryExists(rootStream, candidate)) return false
        return try {
            frameStream.move(childName, rootStream, candidate)
            true
        } catch (_: FileAlreadyExistsException) {
            false
        } catch (_: DirectoryNotEmptyException) {
            false
        } catch (failure: FileSystemException) {
            if (entryExists(rootStream, candidate)) false else throw failure
        }
    }

    // SUPPRESSION-RATIONALE: [ownership-transfer] Opened SecureDirectoryStream transfers to SecureWalkContext.stack and closes deterministically on pop or cleanup.
    @Suppress("MissingUseCall")
    private fun pushChildDirectoryFrame(
        ctx: SecureWalkContext,
        parentStream: SecureDirectoryStream<Path>,
        childName: Path,
        childPath: Path,
        attrs: BasicFileAttributes,
    ) {
        val childStream =
            try {
                parentStream.newDirectoryStream(childName, LinkOption.NOFOLLOW_LINKS)
            } catch (_: NoSuchFileException) {
                null
            } catch (denied: AccessDeniedException) {
                restoreOwnerRwxIfOwned(parentStream, childName, childPath, attrs, ctx.expectedOwner)
                retryOpenChildStream(ctx, parentStream, childName, denied)
            } catch (failure: IOException) {
                ctx.recordFailure(failure)
                null
            }
        if (childStream != null) {
            ctx.stack.addLast(
                SecureFrame(
                    stream = childStream,
                    iterator = childStream.iterator(),
                    path = childPath,
                    nameInParent = childName,
                    ownsStream = true,
                ),
            )
        }
    }

    // SUPPRESSION-RATIONALE: [ownership-transfer] Opened SecureDirectoryStream transfers to SecureWalkContext.stack and closes deterministically on pop or cleanup.
    @Suppress("MissingUseCall")
    private fun retryOpenChildStream(
        ctx: SecureWalkContext,
        parentStream: SecureDirectoryStream<Path>,
        childName: Path,
        initialDenied: AccessDeniedException,
    ): SecureDirectoryStream<Path>? =
        try {
            parentStream.newDirectoryStream(childName, LinkOption.NOFOLLOW_LINKS)
        } catch (_: NoSuchFileException) {
            null
        } catch (retryFailure: IOException) {
            retryFailure.addSuppressed(initialDenied)
            ctx.recordFailure(retryFailure)
            null
        }

    private fun popAndDeleteFrame(ctx: SecureWalkContext) {
        val finished = ctx.stack.removeLast()
        if (finished.ownsStream) {
            try {
                finished.stream.close()
            } catch (failure: IOException) {
                ctx.recordFailure(failure)
            }
        }
        val nameInParent = finished.nameInParent ?: return
        val parent = ctx.stack.lastOrNull() ?: return
        try {
            parent.stream.deleteDirectory(nameInParent)
        } catch (_: NoSuchFileException) {
            // Already removed concurrently.
        } catch (failure: IOException) {
            ctx.recordFailure(failure)
        }
    }

    private fun restoreOwnerRwxIfOwned(
        parentStream: SecureDirectoryStream<Path>,
        childName: Path,
        childPath: Path,
        attrs: BasicFileAttributes,
        expectedOwner: UserPrincipal?,
    ) {
        if (!isEligibleOwnedDirectory(attrs, expectedOwner)) return
        val view = parentStream.getFileAttributeView(childName, PosixFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS) ?: return
        if (!trySetPermissionsViaView(view)) {
            restoreOwnerRwxViaVerifiedPath(childPath, attrs, expectedOwner)
        }
    }

    private fun isEligibleOwnedDirectory(
        attrs: BasicFileAttributes,
        expectedOwner: UserPrincipal?,
    ): Boolean {
        val ownerMatches = attrs !is PosixFileAttributes || expectedOwner == null || attrs.owner() == expectedOwner
        return !attrs.isSymbolicLink && attrs.isDirectory && ownerMatches
    }

    private fun trySetPermissionsViaView(view: PosixFileAttributeView): Boolean =
        try {
            view.setPermissions(OWNER_RWX)
            true
        } catch (_: AccessDeniedException) {
            // JDK UnixSecureDirectoryStream.setPermissions opens with O_RDONLY|O_NOFOLLOW before fchmod,
            // which fails with EACCES on 0000 directories; caller falls back to inode-verified chmod(2).
            false
        } catch (_: IOException) {
            true
        }

    private fun restoreOwnerRwxViaVerifiedPath(
        childPath: Path,
        streamAttrs: BasicFileAttributes,
        expectedOwner: UserPrincipal?,
    ) {
        try {
            val pathAttrs = Files.readAttributes(childPath, PosixFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            val sameInode = streamAttrs.fileKey() != null && pathAttrs.fileKey() == streamAttrs.fileKey()
            if (sameInode && isEligibleOwnedDirectory(pathAttrs, expectedOwner)) {
                Files.setPosixFilePermissions(childPath, OWNER_RWX)
            }
        } catch (_: IOException) {
            // Subsequent open/move surfaces the concrete IOException if access remains denied.
        }
    }

    private fun entryExists(
        stream: SecureDirectoryStream<Path>,
        name: Path,
    ): Boolean =
        try {
            val _ = stream.getFileAttributeView(name, BasicFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS).readAttributes()
            true
        } catch (_: NoSuchFileException) {
            false
        }

    internal fun deleteRecursivelyFallback(
        root: Path,
        expectedOwner: UserPrincipal? = currentUserPrincipal(root),
    ) {
        val stack = ArrayDeque<FallbackFrame>()
        stack.addLast(FallbackFrame(root))
        var firstFailure: IOException? = null
        while (stack.isNotEmpty()) {
            val frame = stack.last()
            if (frame.expanded) {
                stack.removeLast()
                firstFailure = recordIoFailure(firstFailure) { deleteLeafIfExists(frame.path) }
            } else {
                frame.expanded = true
                firstFailure = expandFallbackFrame(frame.path, stack, expectedOwner, firstFailure)
            }
        }
        if (firstFailure != null) throw firstFailure
    }

    private fun expandFallbackFrame(
        dir: Path,
        stack: ArrayDeque<FallbackFrame>,
        expectedOwner: UserPrincipal?,
        existingFailure: IOException?,
    ): IOException? {
        val attrs = readBasicAttributesNoFollow(dir)
        val result: IOException?
        when {
            attrs == null -> {
                stack.removeLast()
                result = existingFailure
            }
            attrs.isSymbolicLink || !attrs.isDirectory -> {
                stack.removeLast()
                result = recordIoFailure(existingFailure) { deleteLeafIfExists(dir) }
            }
            else -> {
                ensurePathDirectoryAccessible(dir, expectedOwner)
                result = listAndQueueFallbackChildren(dir, stack, existingFailure)
            }
        }
        return result
    }

    private fun listAndQueueFallbackChildren(
        dir: Path,
        stack: ArrayDeque<FallbackFrame>,
        existingFailure: IOException?,
    ): IOException? {
        var failure = existingFailure
        val children =
            try {
                Files.newDirectoryStream(dir).use { stream -> stream.toList() }
            } catch (_: NoSuchFileException) {
                stack.removeLast()
                return failure
            } catch (io: IOException) {
                stack.removeLast()
                return if (failure == null) io else failure.also { it.addSuppressed(io) }
            }
        for (child in children) {
            val childAttrs = readBasicAttributesNoFollow(child) ?: continue
            if (childAttrs.isSymbolicLink || !childAttrs.isDirectory) {
                failure = recordIoFailure(failure) { deleteLeafIfExists(child) }
            } else {
                stack.addLast(FallbackFrame(child))
            }
        }
        return failure
    }

    private fun ensurePathDirectoryAccessible(
        path: Path,
        expectedOwner: UserPrincipal?,
    ) {
        val view = Files.getFileAttributeView(path, PosixFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS) ?: return
        try {
            val attrs = view.readAttributes()
            if (isEligibleOwnedDirectory(attrs, expectedOwner) && !attrs.permissions().containsAll(OWNER_RWX)) {
                Files.setPosixFilePermissions(path, OWNER_RWX)
            }
        } catch (_: IOException) {
            // Best-effort permission restoration; subsequent directory open surfaces any real failure.
        }
    }

    private fun readBasicAttributesNoFollow(path: Path): BasicFileAttributes? =
        try {
            Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        } catch (_: NoSuchFileException) {
            null
        }

    private fun currentUserPrincipal(root: Path): UserPrincipal? {
        try {
            if (Files.exists(PROC_SELF)) {
                val view = Files.getFileAttributeView(PROC_SELF, PosixFileAttributeView::class.java)
                if (view != null) return view.readAttributes().owner()
            }
        } catch (_: IOException) {
            // Fall through to UserPrincipalLookupService when /proc/self is unavailable or denied.
        }
        val userName = System.getProperty("user.name") ?: return null
        return try {
            root.fileSystem.userPrincipalLookupService.lookupPrincipalByName(userName)
        } catch (_: IOException) {
            null
        } catch (_: UnsupportedOperationException) {
            null
        }
    }

    private inline fun recordIoFailure(
        existing: IOException?,
        action: () -> Unit,
    ): IOException? =
        try {
            action()
            existing
        } catch (failure: IOException) {
            if (existing == null) failure else existing.also { it.addSuppressed(failure) }
        }

    private fun deleteLeafIfExists(path: Path) {
        try {
            Files.deleteIfExists(path)
        } catch (_: NoSuchFileException) {
            // Already removed concurrently.
        }
    }
}
