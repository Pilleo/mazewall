package dev.mazewall.sbob.core.internal

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Chroot-relative path normalizer and segment-by-segment symlink resolver for container root filesystems. */
internal object OciPathResolver {
    private const val MAX_SYMLINK_HOPS = 16

    fun normalizeBaseDir(rawWorkingDir: String): String = normalizeInitialPath(rawWorkingDir, baseDir = "").orEmpty()

    fun normalizeInitialPath(
        rawPath: String,
        baseDir: String,
    ): String? {
        val stack = ArrayDeque<String>()
        if (!rawPath.startsWith('/') && baseDir.isNotEmpty()) {
            baseDir.split('/').filter { it.isNotEmpty() }.forEach(stack::addLast)
        }
        for (segment in rawPath.replace('\\', '/').split('/')) {
            when (segment) {
                "", "." -> Unit
                ".." -> if (stack.isEmpty()) return null else stack.removeLast()
                else -> stack.addLast(segment)
            }
        }
        return stack.joinToString("/")
    }

    fun resolveVirtualPath(
        rootfs: OciImageReader.VirtualRootfs,
        rawPath: String,
        initialBaseDir: String = "",
    ): OciImageReader.SymlinkResult {
        val pending = seedPendingSegments(rawPath, initialBaseDir)
        val resolved = ArrayDeque<String>()
        var hops = 0
        var error: OciImageReader.SymlinkResult? = null
        while (pending.isNotEmpty() && error == null) {
            val (nextHops, stepError) = processPathSegment(rootfs, rawPath, pending.removeFirst(), resolved, pending, hops)
            hops = nextHops
            error = stepError
        }
        return error ?: OciImageReader.SymlinkResult.Resolved(resolved.joinToString("/"))
    }

    private fun seedPendingSegments(
        rawPath: String,
        initialBaseDir: String,
    ): ArrayDeque<String> {
        val pending = ArrayDeque<String>()
        if (!rawPath.startsWith('/') && initialBaseDir.isNotEmpty()) {
            initialBaseDir.split('/').filter { it.isNotEmpty() }.forEach(pending::addLast)
        }
        rawPath.replace('\\', '/').split('/').forEach(pending::addLast)
        return pending
    }

    private fun processPathSegment(
        rootfs: OciImageReader.VirtualRootfs,
        rawPath: String,
        segment: String,
        resolved: ArrayDeque<String>,
        pending: ArrayDeque<String>,
        hops: Int,
    ): Pair<Int, OciImageReader.SymlinkResult?> =
        when (segment) {
            "", "." -> hops to null
            ".." ->
                if (resolved.isEmpty()) {
                    hops to OciImageReader.SymlinkResult.Escaped(rawPath)
                } else {
                    resolved.removeLast()
                    hops to null
                }
            else -> {
                resolved.addLast(segment)
                expandSymlinkIfPresent(rootfs, resolved, pending, hops)
            }
        }

    private fun expandSymlinkIfPresent(
        rootfs: OciImageReader.VirtualRootfs,
        resolved: ArrayDeque<String>,
        pending: ArrayDeque<String>,
        hops: Int,
    ): Pair<Int, OciImageReader.SymlinkResult?> {
        val joined = resolved.joinToString("/")
        val linkTarget = rootfs.virtualSymlinks[joined] ?: return hops to null
        val nextHops = hops + 1
        if (nextHops > MAX_SYMLINK_HOPS) {
            return nextHops to OciImageReader.SymlinkResult.Broken("Symlink cycle exceeded $MAX_SYMLINK_HOPS hops at '/$joined'")
        }
        if (linkTarget.startsWith('/')) resolved.clear() else resolved.removeLast()
        linkTarget
            .replace('\\', '/')
            .split('/')
            .asReversed()
            .forEach(pending::addFirst)
        return nextHops to null
    }
}
