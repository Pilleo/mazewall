package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.XrayArtifactRole
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

/**
 * Handles manifest directory normalization, Quarkus fast-jar role classification,
 * and symlink-confined `Class-Path` expansion for [XrayArtifactLoader].
 */
internal object XrayManifestClassPathSupport {
    internal const val QUARKUS_ENTRY_POINT = "io.quarkus.bootstrap.runner.QuarkusEntryPoint"
    private val schemePrefixRegex = Regex("""^[a-zA-Z][a-zA-Z0-9+.-]*:""")
    private val whitespaceRegex = Regex("""\s+""")

    fun applyQuarkusFastJarRoles(ctx: XrayArtifactLoader.LoadContext) {
        val quarkusRoots =
            ctx.units
                .filter { it.universe.mainAttributes["Main-Class"]?.trim() == QUARKUS_ENTRY_POINT }
                .map { unit ->
                    val loc = unit.location.replace('\\', '/')
                    if ('/' in loc) loc.substringBeforeLast('/') + "/" else ""
                }.toSet()
        if (quarkusRoots.isEmpty()) return
        for (i in ctx.units.indices) {
            val unit = ctx.units[i]
            val loc = unit.location.replace('\\', '/')
            val isLauncher = unit.universe.mainAttributes["Main-Class"]?.trim() == QUARKUS_ENTRY_POINT
            val isAppJar = quarkusRoots.any { root -> loc.startsWith(root) && isQuarkusAppRelativePath(loc.removePrefix(root)) }
            when {
                isLauncher ->
                    ctx.units[i] =
                        unit.copy(
                            roles = (unit.roles - XrayArtifactRole.APP_ARCHIVE) + XrayArtifactRole.LIBRARY,
                            isAutoAppRootCandidate = false,
                        )
                isAppJar ->
                    ctx.units[i] =
                        unit.copy(
                            roles = (unit.roles - XrayArtifactRole.LIBRARY) + XrayArtifactRole.APP_ARCHIVE,
                            isAutoAppRootCandidate = true,
                        )
            }
        }
    }

    fun expandManifestClassPath(
        header: String?,
        jarDir: Path,
        ctx: XrayArtifactLoader.LoadContext,
        depth: Int,
        loadArchive: (ByteArray, String, Int) -> Unit,
    ) {
        val tokens =
            header
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
                ?.split(whitespaceRegex)
                ?.filter { it.isNotEmpty() }
                ?: return
        val realJarDir =
            try {
                jarDir.toRealPath()
            } catch (ex: IOException) {
                tokens.forEach { token -> ctx.globalGaps.add(XrayArtifactLoader.unanalyzedArtifactGap(token, "Failed to resolve JAR parent directory: ${ex.message.orEmpty()}")) }
                return
            }
        var inspected = 0
        for (token in tokens) {
            if (inspected >= ctx.budgets.maxClassPathEntries) {
                ctx.globalGaps.add(XrayArtifactLoader.unanalyzedArtifactGap(token, "Manifest Class-Path entry count exceeded limit (${ctx.budgets.maxClassPathEntries})"))
                return
            }
            inspected++
            processClassPathToken(token, jarDir, realJarDir, ctx, depth, loadArchive)
        }
    }

    fun normalizeManifestDirPrefix(raw: String?): String? {
        val unified =
            raw
                ?.trim()
                ?.takeIf { it.isNotEmpty() && it.none(MarkdownSanitizer::isControlOrBidiChar) }
                ?.replace('\\', '/')
                ?.takeIf { !it.startsWith('/') }
                ?: return null
        val withoutTrailing = unified.trimEnd('/')
        val isValid =
            withoutTrailing.isNotEmpty() &&
                withoutTrailing.split('/').none { it.isEmpty() || it == "." || it == ".." }
        return if (isValid) "$withoutTrailing/" else null
    }

    private fun processClassPathToken(
        token: String,
        jarDir: Path,
        realJarDir: Path,
        ctx: XrayArtifactLoader.LoadContext,
        depth: Int,
        loadArchive: (ByteArray, String, Int) -> Unit,
    ) {
        val (relLabel, realFile) = resolveConfinedClassPathEntry(token, jarDir, realJarDir, ctx) ?: return
        if (!ctx.visitedClassPathFiles.add(realFile)) return
        if (!XrayArtifactDiscovery.hasArchiveExtension(relLabel)) {
            ctx.globalGaps.add(XrayArtifactLoader.unanalyzedArtifactGap(token, "Manifest Class-Path entry is not a .jar or .war archive"))
        } else {
            XrayArtifactLoader.readRegularFileBounded(realFile, relLabel, ctx)?.let { bytes ->
                loadArchive(bytes, relLabel, depth)
            }
        }
    }

    private fun isQuarkusAppRelativePath(rel: String): Boolean {
        val child =
            when {
                '!' in rel || !rel.endsWith(".jar", ignoreCase = true) -> null
                rel.startsWith("app/") -> rel.removePrefix("app/")
                rel.startsWith("quarkus/") -> rel.removePrefix("quarkus/")
                else -> null
            }
        return !child.isNullOrEmpty() && '/' !in child
    }

    private fun resolveConfinedClassPathEntry(
        token: String,
        jarDir: Path,
        realJarDir: Path,
        ctx: XrayArtifactLoader.LoadContext,
    ): Pair<String, Path>? {
        val rejection = validateCandidateBeforeRealPath(token, jarDir)
        val result =
            if (rejection != null) {
                ctx.globalGaps.add(XrayArtifactLoader.unanalyzedArtifactGap(token, rejection))
                null
            } else {
                val candidate = jarDir.resolve(token.replace('\\', '/')).normalize()
                val rel = jarDir.relativize(candidate)
                resolveRealCandidate(token, candidate, rel, realJarDir, ctx)
            }
        return result
    }

    private fun validateCandidateBeforeRealPath(
        token: String,
        jarDir: Path,
    ): String? {
        val tokenError = validateClassPathToken(token)
        if (tokenError != null) return tokenError
        val candidate = jarDir.resolve(token.replace('\\', '/')).normalize()
        val rel = jarDir.relativize(candidate)
        return when {
            !candidate.startsWith(jarDir) || candidate == jarDir -> "Manifest Class-Path entry escapes JAR directory"
            hasSymlinkSegment(jarDir, rel) -> "Manifest Class-Path entry resolves through a symbolic link"
            !Files.exists(candidate, LinkOption.NOFOLLOW_LINKS) -> "Manifest Class-Path entry does not exist"
            else -> null
        }
    }

    private fun resolveRealCandidate(
        token: String,
        candidate: Path,
        rel: Path,
        realJarDir: Path,
        ctx: XrayArtifactLoader.LoadContext,
    ): Pair<String, Path>? {
        val realCandidate =
            try {
                candidate.toRealPath()
            } catch (ex: IOException) {
                ctx.globalGaps.add(XrayArtifactLoader.unanalyzedArtifactGap(token, "Manifest Class-Path entry could not be resolved: ${ex.message.orEmpty()}"))
                return null
            }
        return when {
            !realCandidate.startsWith(realJarDir) -> {
                ctx.globalGaps.add(XrayArtifactLoader.unanalyzedArtifactGap(token, "Manifest Class-Path entry escapes JAR directory"))
                null
            }
            !Files.isRegularFile(realCandidate, LinkOption.NOFOLLOW_LINKS) -> {
                ctx.globalGaps.add(XrayArtifactLoader.unanalyzedArtifactGap(token, "Manifest Class-Path entry is not a regular file"))
                null
            }
            else -> rel.toString().replace('\\', '/') to realCandidate
        }
    }

    private fun validateClassPathToken(token: String): String? =
        when {
            token.any(MarkdownSanitizer::isControlOrBidiChar) -> "Manifest Class-Path entry contains control or BiDi character"
            "://" in token || schemePrefixRegex.containsMatchIn(token) -> "Manifest Class-Path entry uses forbidden URL scheme"
            token.startsWith('/') || token.startsWith('\\') -> "Manifest Class-Path entry must be a relative path"
            else -> null
        }

    private fun hasSymlinkSegment(
        baseDir: Path,
        relativePath: Path,
    ): Boolean {
        var current = baseDir
        for (segment in relativePath) {
            current = current.resolve(segment)
            if (Files.isSymbolicLink(current)) return true
        }
        return false
    }
}
