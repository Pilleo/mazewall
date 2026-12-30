package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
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
        val subjectName = "${rootCtx.groupId}:${rootCtx.artifactId}:${rootCtx.version}"
        val managed =
            MavenPomParser.collectLocalDependencyManagement(
                chain.mapIndexed { idx, entry -> entry.raw.dependencyManagement to contexts[idx] },
                subjectName,
                fetchRemotePom,
            )
        val skips = MavenPomParser.SkipCounter()
        val deps =
            rootRaw.dependencies.mapNotNull { rawDep ->
                resolveLocalDependency(rawDep, rootCtx, managed, subjectName, skips)
            }
        return LocalProjectPom(
            subjectName = subjectName,
            dependencies = deps,
            skippedOptionalOrProvided = skips.optionalOrProvided,
        )
    }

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
        if (baseDir == null || relativePath == null) return null
        val candidate =
            try {
                val resolved = baseDir.resolve(relativePath).normalize()
                if (Files.isDirectory(resolved, LinkOption.NOFOLLOW_LINKS)) resolved.resolve("pom.xml") else resolved
            } catch (_: InvalidPathException) {
                return null
            }
        if (Files.isSymbolicLink(candidate)) {
            throwInvalidConfig("Refusing symlinked local parent POM: $candidate")
        }
        return candidate.takeIf { Files.isRegularFile(it, LinkOption.NOFOLLOW_LINKS) }
    }

    private fun tryLoadMatchingLocalParent(
        candidate: Path,
        expected: MavenPomParser.RawParentRef,
    ): Pair<Path, MavenPomParser.RawPom>? {
        val bytes = readLocalPomBytes(candidate, "Local parent POM")
        val parsed = MavenPomParser.parseRawPomXml(bytes, candidate.toString(), expected.artifactId)
        val actualGroup = parsed.groupId ?: parsed.parent?.groupId
        val actualVersion = parsed.version ?: parsed.parent?.version
        val matches =
            actualGroup == expected.groupId &&
                parsed.artifactId == expected.artifactId &&
                (actualVersion == null || actualVersion == expected.version)
        return if (matches) candidate to parsed else null
    }

    private fun readLocalPomBytes(
        path: Path,
        label: String,
    ): ByteArray {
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
    ): ResolvedPomDependency? {
        val groupId = PomInterpolator.interpolate(raw.groupId, ctx)
        val artifactId = PomInterpolator.interpolate(raw.artifactId, ctx)
        val classifier = raw.classifier?.let { PomInterpolator.interpolate(it, ctx) }?.takeIf { it.isNotBlank() }
        val rawType = PomInterpolator.interpolate(raw.type, ctx).lowercase(Locale.ROOT).ifBlank { "jar" }
        val managedEntry = managed[MavenPomParser.ManagedKey(groupId, artifactId, rawType, classifier.orEmpty())]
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
