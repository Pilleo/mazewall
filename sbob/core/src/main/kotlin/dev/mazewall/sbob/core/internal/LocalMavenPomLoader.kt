package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Loads a local Maven `pom.xml`, walking `<relativePath>` parent chains safely with remote parent/BOM fallback. */
internal object LocalMavenPomLoader {
    private const val MAX_PARENT_DEPTH = 12
    private val SKIPPED_TYPES: Set<String> = setOf("pom", "javadoc", "sources", "test-jar")
    private val FOLLOWED_SCOPES: Set<String> = setOf("", "compile", "runtime")

    private data class LocalChainEntry(
        val raw: MavenPomParser.RawPom,
        val groupFallback: String,
        val versionFallback: String,
    )

    fun parse(
        pomPath: Path,
        fetchRemotePom: (GavCoordinate) -> ByteArray,
    ): LocalProjectPom {
        val rootBytes = readLocalPomBytes(pomPath, "Local POM")
        val normalizedPath = pomPath.toAbsolutePath().normalize()
        val fallbackArtifactId = normalizedPath.fileName?.toString() ?: "project"
        val rootRaw = MavenPomParser.parseRawPomXml(rootBytes, normalizedPath.toString(), fallbackArtifactId)
        val chain = loadLocalParentChain(normalizedPath, rootRaw, fetchRemotePom)
        val mergedProps = LinkedHashMap<String, String>()
        for (idx in chain.lastIndex downTo 0) {
            mergedProps.putAll(chain[idx].raw.properties)
        }
        val contexts = chain.map { entry -> buildRawPomContext(entry.raw, entry.groupFallback, entry.versionFallback, mergedProps) }
        val rootCtx = contexts.first()
        val subjectName = formatSubjectName(rootCtx, fallbackArtifactId)
        val managed =
            MavenPomParser.collectLocalDependencyManagement(
                chain.mapIndexed { idx, entry -> entry.raw.dependencyManagement to contexts[idx] },
                subjectName,
                fetchRemotePom,
            )
        val skips = MavenPomParser.SkipCounter()
        val seenKeys = HashSet<MavenPomParser.ManagedKey>()
        val deps =
            buildList {
                for (idx in chain.indices) {
                    val ownerCtx = contexts[idx]
                    val ownerLabel = formatSubjectName(ownerCtx, fallbackArtifactId)
                    for (rawDep in chain[idx].raw.dependencies) {
                        resolveLocalDependency(rawDep, ownerCtx, managed, ownerLabel, skips, seenKeys)?.let(::add)
                    }
                }
            }
        return LocalProjectPom(
            subjectName = subjectName,
            dependencies = deps,
            skippedOptionalOrProvided = skips.optionalOrProvided,
        )
    }

    private fun formatSubjectName(
        ctx: PomContext,
        fallbackArtifactId: String,
    ): String =
        listOf(ctx.groupId, ctx.artifactId, ctx.version)
            .filter { it.isNotBlank() }
            .joinToString(":")
            .ifBlank { fallbackArtifactId }

    private fun loadLocalParentChain(
        rootPath: Path,
        rootRaw: MavenPomParser.RawPom,
        fetchRemotePom: (GavCoordinate) -> ByteArray,
    ): List<LocalChainEntry> {
        val chain = mutableListOf<LocalChainEntry>()
        val visitedPaths = HashSet<Path>()
        visitedPaths.add(canonicalLocalPath(rootPath))
        var currentDir = rootPath.parent
        var currentRaw = rootRaw
        chain.add(
            LocalChainEntry(
                raw = rootRaw,
                groupFallback = rootRaw.groupId ?: rootRaw.parent?.groupId.orEmpty(),
                versionFallback = rootRaw.version ?: rootRaw.parent?.version.orEmpty(),
            ),
        )
        var depth = 0
        var remoteParentRef: MavenPomParser.RawParentRef? = null
        while (true) {
            val parentRef = currentRaw.parent ?: break
            depth += 1
            if (depth > MAX_PARENT_DEPTH) {
                throwInvalidConfig("Local Maven <parent> chain exceeded max depth $MAX_PARENT_DEPTH at $rootPath.")
            }
            val localMatch = resolveLocalParentFile(currentDir, parentRef.relativePath)?.let { tryLoadMatchingLocalParent(it, parentRef) }
            if (localMatch == null) {
                remoteParentRef = parentRef
                break
            }
            val (parentPath, parentRaw) = localMatch
            if (!visitedPaths.add(canonicalLocalPath(parentPath))) {
                throwInvalidConfig("Cyclic local Maven <parent> chain detected at $parentPath.")
            }
            chain.add(
                LocalChainEntry(
                    raw = parentRaw,
                    groupFallback = parentRaw.groupId ?: parentRef.groupId,
                    versionFallback = parentRaw.version ?: parentRef.version,
                ),
            )
            currentDir = parentPath.parent
            currentRaw = parentRaw
        }
        remoteParentRef?.let { ref ->
            val remoteChain = MavenPomParser.loadRemoteParentChainFromRef(ref, rootPath.toString(), depth, fetchRemotePom)
            remoteChain.forEach { entry ->
                chain.add(
                    LocalChainEntry(
                        raw = entry.raw,
                        groupFallback = entry.coordinate.groupId,
                        versionFallback = entry.coordinate.version,
                    ),
                )
            }
        }
        return chain
    }

    private fun resolveLocalParentFile(
        baseDir: Path?,
        relativePath: String?,
    ): Path? {
        val trimmed = relativePath?.trim().orEmpty()
        if (baseDir == null || trimmed.isEmpty()) return null
        if ('\\' in trimmed) {
            throwInvalidConfig("Invalid backslash in local Maven <relativePath>: '$trimmed'")
        }
        val rel =
            try {
                Path.of(trimmed)
            } catch (_: InvalidPathException) {
                return null
            }
        if (rel.isAbsolute) {
            throwInvalidConfig("Absolute local Maven <relativePath> is not allowed: '$trimmed'")
        }
        val walked = walkRelativeNoSymlinks(baseDir.toAbsolutePath().normalize(), rel, trimmed)
        val candidate =
            if (Files.isDirectory(walked, LinkOption.NOFOLLOW_LINKS)) {
                val pomChild = walked.resolve("pom.xml")
                if (Files.isSymbolicLink(pomChild)) {
                    throwInvalidConfig("Refusing symlinked local parent POM: $pomChild")
                }
                pomChild
            } else {
                walked
            }
        val lowerName =
            candidate
                .fileName
                ?.toString()
                ?.lowercase(Locale.ROOT)
                .orEmpty()
        return candidate.takeIf {
            if (!Files.isRegularFile(it, LinkOption.NOFOLLOW_LINKS)) {
                false
            } else if (!lowerName.endsWith(".xml")) {
                throwInvalidConfig("Refusing non-XML local parent <relativePath>: '$trimmed'")
            } else {
                true
            }
        }
    }

    private fun walkRelativeNoSymlinks(
        baseDir: Path,
        rel: Path,
        rawRelativePath: String,
    ): Path {
        var cursor = baseDir
        for (part in rel) {
            val segment = part.toString()
            when (segment) {
                "." -> Unit
                ".." -> {
                    if (Files.isSymbolicLink(cursor)) {
                        throwInvalidConfig("Refusing symlinked directory in local <relativePath> '$rawRelativePath': $cursor")
                    }
                    cursor = cursor.parent ?: throwInvalidConfig("Local <relativePath> '$rawRelativePath' escapes filesystem root")
                }
                else -> {
                    cursor = cursor.resolve(segment)
                    if (Files.isSymbolicLink(cursor)) {
                        throwInvalidConfig("Refusing symlinked path segment in local <relativePath> '$rawRelativePath': $cursor")
                    }
                }
            }
        }
        return cursor
    }

    private fun tryLoadMatchingLocalParent(
        candidate: Path,
        expected: MavenPomParser.RawParentRef,
    ): Pair<Path, MavenPomParser.RawPom>? {
        val bytes = readLocalPomBytes(candidate, "Local parent POM")
        val parsed = MavenPomParser.parseRawPomXml(bytes, candidate.toString(), fallbackArtifactId = "")
        val actualGroup = parsed.groupId ?: parsed.parent?.groupId
        val actualVersion = parsed.version ?: parsed.parent?.version
        val matches =
            actualGroup == expected.groupId &&
                parsed.artifactId == expected.artifactId &&
                actualVersion == expected.version
        return if (matches) candidate to parsed else null
    }

    private fun readLocalPomBytes(
        path: Path,
        label: String,
    ): ByteArray {
        validatePathNoSymlinkBeforeDotDotAndParent(path, label)
        val attrs =
            try {
                Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (_: NoSuchFileException) {
                throwInvalidConfig("Missing $label: $path")
            } catch (ex: IOException) {
                throwInvalidConfig("Failed to stat $label '$path': ${ex.message.orEmpty()}", ex)
            }
        if (attrs.isSymbolicLink) {
            throwInvalidConfig("Refusing symlink $label: $path")
        }
        if (!attrs.isRegularFile) {
            throwInvalidConfig("$label path is not a regular file: $path")
        }
        if (attrs.size() > MavenPomParser.MAX_POM_BYTES) {
            throwInvalidConfig("$label '$path' (${attrs.size()} bytes) exceeds limit (${MavenPomParser.MAX_POM_BYTES} bytes)")
        }
        return try {
            val bytes = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(MavenPomParser.MAX_POM_BYTES + 1) }
            if (bytes.size > MavenPomParser.MAX_POM_BYTES) {
                throwInvalidConfig("$label '$path' exceeds limit (${MavenPomParser.MAX_POM_BYTES} bytes)")
            }
            bytes
        } catch (ex: IOException) {
            throwInvalidConfig("Failed reading $label '$path': ${ex.message.orEmpty()}", ex)
        }
    }

    private fun validatePathNoSymlinkBeforeDotDotAndParent(
        path: Path,
        label: String,
    ) {
        val abs = path.toAbsolutePath()
        val norm = abs.normalize()
        if (Files.isSymbolicLink(path) || Files.isSymbolicLink(norm)) {
            throwInvalidConfig("Refusing symlink $label: $path")
        }
        val root = abs.root
        val stack = ArrayDeque<Path>()
        for (part in abs) {
            when (part.toString()) {
                "." -> Unit
                ".." -> {
                    val popped = stack.removeLastOrNull()
                    if (popped != null && Files.isSymbolicLink(popped)) {
                        throwInvalidConfig("Refusing to traverse symlinked ancestor before '..' for $label: $path")
                    }
                }
                else -> stack.addLast((stack.lastOrNull() ?: root)?.resolve(part) ?: part)
            }
        }
        val parent = norm.parent
        if (parent != null && Files.isSymbolicLink(parent)) {
            throwInvalidConfig("Refusing $label inside symlinked directory: $parent")
        }
    }

    private fun canonicalLocalPath(path: Path): Path =
        try {
            path.toRealPath(LinkOption.NOFOLLOW_LINKS)
        } catch (_: IOException) {
            path.toAbsolutePath().normalize()
        }

    private fun resolveLocalDependency(
        raw: MavenPomParser.RawDependency,
        ctx: PomContext,
        managed: Map<MavenPomParser.ManagedKey, MavenPomParser.ManagedEntry>,
        ownerLabel: String,
        skips: MavenPomParser.SkipCounter,
        seenKeys: MutableSet<MavenPomParser.ManagedKey>,
    ): ResolvedPomDependency? {
        val groupId = PomInterpolator.interpolate(raw.groupId, ctx)
        val artifactId = PomInterpolator.interpolate(raw.artifactId, ctx)
        val classifier = raw.classifier?.let { PomInterpolator.interpolate(it, ctx) }?.takeIf { it.isNotBlank() }
        val rawType = PomInterpolator.interpolate(raw.type, ctx).lowercase(Locale.ROOT).ifBlank { "jar" }
        val key = MavenPomParser.ManagedKey(groupId, artifactId, rawType, classifier.orEmpty())
        if (!seenKeys.add(key)) return null
        val managedEntry = managed[key]
        val scope = PomInterpolator.interpolate(raw.scope, ctx).lowercase(Locale.ROOT).ifBlank { managedEntry?.scope.orEmpty() }
        val optional = resolveOptionalFlag(raw.optionalRaw, ctx, managedEntry)
        val version = PomInterpolator.interpolate(raw.version, ctx).ifBlank { managedEntry?.version.orEmpty() }
        if (shouldSkipDependency(rawType, scope, optional, skips)) return null
        validateLocalDependencyFields(groupId, artifactId, version, classifier, ownerLabel)
        val coord = parseLocalDependencyCoord(groupId, artifactId, version, classifier, ownerLabel)
        val mergedExclusions = MavenPomParser.resolveExclusions(raw.exclusions, ctx) + managedEntry?.exclusions.orEmpty()
        return ResolvedPomDependency(
            coordinate = coord,
            type = rawType,
            scope = scope.ifBlank { "compile" },
            optional = false,
            exclusions = mergedExclusions,
        )
    }

    private fun resolveOptionalFlag(
        optionalRaw: String?,
        ctx: PomContext,
        managedEntry: MavenPomParser.ManagedEntry?,
    ): Boolean =
        optionalRaw?.let { PomInterpolator.interpolate(it, ctx).equals("true", ignoreCase = true) }
            ?: managedEntry?.optional
            ?: false

    private fun shouldSkipDependency(
        rawType: String,
        scope: String,
        optional: Boolean,
        skips: MavenPomParser.SkipCounter,
    ): Boolean {
        if (rawType in SKIPPED_TYPES) return true
        if (scope == "provided" || (optional && scope in FOLLOWED_SCOPES)) {
            skips.optionalOrProvided += 1
            return true
        }
        return scope !in FOLLOWED_SCOPES
    }

    private fun validateLocalDependencyFields(
        groupId: String,
        artifactId: String,
        version: String,
        classifier: String?,
        ownerLabel: String,
    ) {
        val fields = listOfNotNull(groupId, artifactId, version, classifier)
        if (fields.any { it.contains("\${") }) {
            throwInvalidConfig("Unresolved placeholder in dependency '$groupId:$artifactId:$version' declared by $ownerLabel.")
        }
        if (version.isBlank() || version.any { it == '[' || it == ']' || it == '(' || it == ')' || it == ',' }) {
            throwInvalidConfig("Missing or range version '$version' for dependency '$groupId:$artifactId' declared by $ownerLabel.")
        }
    }

    private fun parseLocalDependencyCoord(
        groupId: String,
        artifactId: String,
        version: String,
        classifier: String?,
        ownerLabel: String,
    ): GavCoordinate =
        try {
            GavCoordinate(groupId = groupId, artifactId = artifactId, version = version, classifier = classifier)
        } catch (ex: SbobFailureException) {
            throwInvalidConfig(
                "Invalid dependency coordinate '$groupId:$artifactId:$version' declared by $ownerLabel: ${ex.message.orEmpty()}",
                ex,
            )
        }

    private fun buildRawPomContext(
        raw: MavenPomParser.RawPom,
        groupFallback: String,
        versionFallback: String,
        mergedProps: Map<String, String>,
    ): PomContext {
        val parentRef = raw.parent
        val seedCtx =
            PomContext(
                properties = mergedProps,
                groupId = groupFallback,
                artifactId = raw.artifactId,
                version = versionFallback,
                parentGroupId = parentRef?.groupId,
                parentArtifactId = parentRef?.artifactId,
                parentVersion = parentRef?.version,
            )
        val resolvedGroup = PomInterpolator.interpolate(raw.groupId ?: parentRef?.groupId ?: groupFallback, seedCtx)
        val resolvedVersion = PomInterpolator.interpolate(raw.version ?: parentRef?.version ?: versionFallback, seedCtx)
        return PomContext(
            properties = mergedProps,
            groupId = resolvedGroup,
            artifactId = raw.artifactId,
            version = resolvedVersion,
            parentGroupId = parentRef?.groupId,
            parentArtifactId = parentRef?.artifactId,
            parentVersion = parentRef?.version,
            contextSteps = seedCtx.contextSteps,
        )
    }

    private fun throwInvalidConfig(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)
}
