// @ref: docs/architecture/portals.md
@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal

import dev.mazewall.portal.internal.PortalCachePaths
import dev.mazewall.portal.internal.PortalWorkerModulePath
import dev.mazewall.portal.spi.ClasspathTrustContext
import dev.mazewall.portal.spi.FileIdentity
import dev.mazewall.portal.spi.LazyPortalCacheRoot
import dev.mazewall.portal.spi.PortalClasspathModules
import dev.mazewall.portal.spi.PortalClasspathResolutionState
import dev.mazewall.portal.spi.PortalClasspathSnapshots
import dev.mazewall.portal.spi.PosixPathTrust
import dev.mazewall.portal.spi.RawPortalClasspathValidation
import dev.mazewall.portal.spi.RuntimePortalProtocol
import dev.mazewall.portal.spi.UserPrivateGroupTrust
import dev.mazewall.portal.spi.VerifiedWorkerCache
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.URI
import java.net.URISyntaxException
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path

/**
 * Resolved worker launch classpaths separating the 5 trusted named Mazewall runtime module JARs
 * (`--module-path`) from untrusted guest JARs (`--guest-classpath`).
 */
@ConsistentCopyVisibility
public data class ResolvedPortalClasspath internal constructor(
    public val modulePath: List<Path>,
    public val guestClasspath: List<Path>,
    internal val pinnedReadOnlyPaths: Map<Path, FileIdentity> = emptyMap(),
) {
    /** Returns the pinned `(st_dev, st_ino)` count for materialized/extracted snapshot JARs. */
    public val pinnedSnapshotCount: Int
        get() = pinnedReadOnlyPaths.size
}

/**
 * Zero-plumbing portal classpath resolver backed by [VerifiedWorkerCache].
 *
 * Runs **before** Landlock installation:
 * - **Exploded directories (IDE / Gradle / Maven):** Deterministically packs each directory into a
 *   content-hashed immutable `0400` JAR snapshot inside [VerifiedWorkerCache], reusing existing
 *   verified snapshots when digests match. Exploded directories are never granted to Landlock.
 * - **Spring Boot nested fat-JARs (`jar:nested:` / `BOOT-INF/lib/`):** Extracts only (a) the 5
 *   trusted Mazewall runtime module JARs onto `--module-path` and (b) guest JARs matched by an
 *   explicit caller allowlist or `META-INF/mazewall/worker-deps.txt` onto `--guest-classpath`,
 *   pinned `0400` inside [VerifiedWorkerCache].
 * - **Non-Boot classpaths (`mvn test`, `java -cp`, `bootRun`):** Applies the same fail-closed
 *   `guestJarAllowlist` + `META-INF/mazewall/worker-deps.txt` filter to regular `.jar` entries
 *   and locates `implementationClassName` via pure filesystem/ZIP probes (zero host classloading).
 * - **Merged Shadow/Shade uber-JARs:** Fails fast with an actionable diagnostic explaining the
 *   JPMS `--module-path` vs. `--guest-classpath` native-access trust split and remediation steps.
 */
public object PortalClasspath {
    public const val WORKER_DEPS_RESOURCE: String = PortalClasspathSnapshots.WORKER_DEPS_RESOURCE

    /**
     * Returns the default owner-only `0700` cache directory for portal classpath snapshots.
     *
     * Uses `-Ddev.mazewall.portal.cacheDir`, `$XDG_CACHE_HOME/mazewall/portal-classpath`,
     * `$user.home/.cache/mazewall/portal-classpath`, or a UID-scoped path under `java.io.tmpdir`.
     */
    @JvmStatic
    public fun defaultCacheDirectory(): Path = PortalCachePaths.defaultClasspathCache()

    internal fun resolveDefaultCacheDirectory(
        configuredProperty: String?,
        xdgCacheHome: String?,
        userHome: String?,
        tmpDir: String?,
        uid: Long,
        strictMode: Boolean = true,
    ): Path =
        PortalCachePaths.resolveClasspathCache(
            configuredProperty = configuredProperty,
            xdgCacheHome = xdgCacheHome,
            userHome = userHome,
            tmpDir = tmpDir,
            uid = uid,
            strictMode = strictMode,
        )

    /**
     * Resolves `--module-path` and `--guest-classpath` entries for [contract], snapshotting
     * exploded directories, selectively extracting Spring Boot `BOOT-INF/lib/` archives into
     * [cacheDirectory] backed by [VerifiedWorkerCache], and locating [implementationClassName]
     * (when supplied) via pure filesystem/ZIP inspection with zero host classloading.
     */
    @JvmStatic
    @JvmOverloads
    public fun resolve(
        contract: Class<*>,
        configured: List<Path> = emptyList(),
        containmentPolicy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
        cacheDirectory: Path? = null,
        guestJarAllowlist: Set<String> = emptySet(),
        implementationClassName: String? = null,
    ): ResolvedPortalClasspath {
        implementationClassName?.let(RuntimePortalProtocol::validateImplementationClassName)
        val state = newState(containmentPolicy, cacheDirectory, guestJarAllowlist, contract.classLoader)
        configured.forEach { classifyConfiguredEntry(it, state) }
        val candidates = autoDiscoveredCandidates(contract)
        ensureContractCodeSource(contract, state)
        if (implementationClassName != null) {
            ensureImplementationCodeSource(implementationClassName, candidates, state)
        }
        if (state.processedSpringBootArchives.isEmpty()) {
            discoverClassLoaderWorkerDeps(contract.classLoader, state)
        }
        val needModules = state.trustedByModule.keys != PortalWorkerModulePath.REQUIRED_MODULES
        val needNonBootAllowlistedGuests = state.processedSpringBootArchives.isEmpty() && state.effectiveAllowlist().isNotEmpty()
        if (needModules || needNonBootAllowlistedGuests) {
            candidates.forEach { processCandidate(it, state, includeGuests = true) }
        }
        requireAllModulesPresent(state)
        val validatedModules = RawPortalClasspathValidation.validateWorkerRuntimeClasspath(state.trustedByModule.values.toList(), containmentPolicy)
        val validatedGuests = RawPortalClasspathValidation.validateHandlerClasspath(state.guestEntries, containmentPolicy)
        return ResolvedPortalClasspath(
            modulePath = validatedModules,
            guestClasspath = validatedGuests,
            pinnedReadOnlyPaths = state.pinned.filterKeys { it in validatedModules || it in validatedGuests },
        )
    }

    /** Discovers and validates the 5 trusted Mazewall runtime module JARs without requiring guest entries. */
    @JvmStatic
    @JvmOverloads
    public fun discoverRuntimeModules(
        containmentPolicy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
        cacheDirectory: Path? = null,
    ): List<Path> {
        val state = newState(containmentPolicy, cacheDirectory, emptySet(), Portals::class.java.classLoader)
        for (candidate in autoDiscoveredCandidates(contract = null)) {
            processCandidate(candidate, state, includeGuests = false)
            if (state.trustedByModule.keys == PortalWorkerModulePath.REQUIRED_MODULES) break
        }
        requireAllModulesPresent(state)
        return RawPortalClasspathValidation.validateWorkerRuntimeClasspath(state.trustedByModule.values.toList(), containmentPolicy)
    }

    /**
     * Deterministically packs an exploded class/resource [directory] into an immutable `0400`
     * content-hashed JAR snapshot inside [cacheDirectory] (validated via [VerifiedWorkerCache]).
     */
    @JvmStatic
    @JvmOverloads
    public fun snapshotDirectory(
        directory: Path,
        cacheDirectory: Path = defaultCacheDirectory(),
        containmentPolicy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
    ): Path {
        val strictMode = PortalClasspathSnapshots.isStrictPolicy(containmentPolicy)
        val trust = if (strictMode) ClasspathTrustContext.currentProcess() else null
        val cache = VerifiedWorkerCache.directory(cacheDirectory, strictMode)
        val uid = resolveCurrentUid(strictMode)
        return PortalClasspathSnapshots.snapshotDirectory(directory, cache, strictMode, trust, uid).path
    }

    /**
     * Parses a Spring Boot nested fat-JAR URL (`jar:nested:`, `nested:`, or `jar:file:`) into
     * the outer fat-JAR filesystem [Path], or returns `null` when [uri] is not a Spring Boot URL.
     */
    @JvmStatic
    public fun parseSpringBootArchivePath(uri: URI): Path? = PortalClasspathSnapshots.parseSpringBootArchivePath(uri)

    /** Parses a `META-INF/mazewall/worker-deps.txt` allowlist stream strictly. */
    @JvmStatic
    public fun parseWorkerDepsAllowlist(input: InputStream): Set<String> = PortalClasspathSnapshots.parseWorkerDepsAllowlist(input)

    internal fun verifyPinnedFile(
        path: Path,
        expected: FileIdentity,
        expectedUid: Long = PosixPathTrust.currentUid(),
    ): Path = PortalClasspathSnapshots.verifyPinnedFile(path, expected, expectedUid)

    private sealed interface DiscoveredCandidate {
        data class PathEntry(
            val path: Path,
            val fromAnchor: Boolean,
        ) : DiscoveredCandidate

        data class SpringBootArchive(
            val archivePath: Path,
        ) : DiscoveredCandidate
    }

    private fun newState(
        containmentPolicy: PortalContainmentPolicy,
        cacheDirectory: Path?,
        guestJarAllowlist: Set<String>,
        contractClassLoader: ClassLoader?,
    ): PortalClasspathResolutionState {
        val strictMode = PortalClasspathSnapshots.isStrictPolicy(containmentPolicy)
        val trust = if (strictMode) ClasspathTrustContext.currentProcess() else null
        val allowlist = guestJarAllowlist.mapTo(LinkedHashSet()) { PortalClasspathSnapshots.validateAllowlistEntry(it, "guestJarAllowlist") }
        val effectiveCache = cacheDirectory ?: PortalCachePaths.defaultClasspathCache(strictMode)
        return PortalClasspathResolutionState(
            strictMode = strictMode,
            trust = trust,
            currentUid = resolveCurrentUid(strictMode),
            cache = LazyPortalCacheRoot(effectiveCache, strictMode),
            explicitAllowlist = allowlist,
            contractClassLoader = contractClassLoader,
        )
    }

    private fun resolveCurrentUid(strictMode: Boolean): Long =
        if (strictMode) {
            PosixPathTrust.currentUid()
        } else {
            try {
                PosixPathTrust.currentUid()
            } catch (_: IOException) {
                -1L
            } catch (_: UnsupportedOperationException) {
                -1L
            }
        }

    private fun classifyConfiguredEntry(
        entry: Path,
        state: PortalClasspathResolutionState,
    ) {
        val normalized = PortalClasspathModules.resolvePathForPolicy(entry, state.strictMode, "workerClasspath")
        if (Files.isDirectory(normalized, NOFOLLOW_LINKS)) {
            val snapshot = PortalClasspathSnapshots.snapshotDirectory(normalized, state.cache.requireDir(), state.strictMode, state.trust, state.currentUid)
            val moduleName = PortalClasspathSnapshots.readTrustedModuleName(snapshot.path)
            if (moduleName != null) {
                state.addTrustedModule(moduleName, snapshot.path, snapshot.identity)
            } else {
                state.discoveredAllowlist.addAll(PortalClasspathModules.readWorkerDepsFromDirectory(normalized, state.strictMode))
                addGuestIfAbsent(state, snapshot.path, snapshot.identity)
            }
            return
        }

        require(Files.isRegularFile(normalized, NOFOLLOW_LINKS) && PortalClasspathSnapshots.isJarFileName(normalized)) {
            "workerClasspath entry must be a regular .jar file or exploded directory: $normalized"
        }
        if (PortalClasspathSnapshots.isSpringBootArchive(normalized)) {
            PortalClasspathSnapshots.extractFromSpringBootArchive(normalized, state, includeGuests = true)
            return
        }
        val moduleName = PortalClasspathSnapshots.readTrustedModuleName(normalized)
        if (moduleName != null) {
            state.addTrustedModule(moduleName, normalized)
        } else {
            PortalClasspathSnapshots.rejectIfMergedUberJar(normalized)
            state.discoveredAllowlist.addAll(PortalClasspathModules.readWorkerDepsFromJar(normalized))
            addGuestIfAbsent(state, normalized, identity = null)
        }
    }

    private fun processCandidate(
        candidate: DiscoveredCandidate,
        state: PortalClasspathResolutionState,
        includeGuests: Boolean,
    ) {
        when (candidate) {
            is DiscoveredCandidate.SpringBootArchive ->
                PortalClasspathSnapshots.extractFromSpringBootArchive(candidate.archivePath, state, includeGuests)
            is DiscoveredCandidate.PathEntry -> processPathCandidate(candidate, state, includeGuests)
        }
    }

    private fun processPathCandidate(
        candidate: DiscoveredCandidate.PathEntry,
        state: PortalClasspathResolutionState,
        includeGuests: Boolean,
    ) {
        val path = PortalClasspathModules.canonicalizeIfExistsForPolicy(candidate.path, state.strictMode) ?: return
        if (Files.isRegularFile(path, NOFOLLOW_LINKS) && PortalClasspathSnapshots.isJarFileName(path)) {
            processJarCandidate(path, state, includeGuests)
        } else if (candidate.fromAnchor && Files.isDirectory(path, NOFOLLOW_LINKS)) {
            val snapshot = PortalClasspathSnapshots.snapshotDirectory(path, state.cache.requireDir(), state.strictMode, state.trust, state.currentUid)
            val moduleName = PortalClasspathSnapshots.readTrustedModuleName(snapshot.path)
            if (moduleName != null) {
                state.addTrustedModule(moduleName, snapshot.path, snapshot.identity, allowDuplicate = true)
            }
        }
    }

    private fun processJarCandidate(
        path: Path,
        state: PortalClasspathResolutionState,
        includeGuests: Boolean,
    ) {
        if (PortalClasspathSnapshots.isSpringBootArchive(path)) {
            val extractGuests =
                includeGuests &&
                    (state.trustedByModule.keys != PortalWorkerModulePath.REQUIRED_MODULES || state.effectiveAllowlist().isNotEmpty())
            PortalClasspathSnapshots.extractFromSpringBootArchive(path, state, includeGuests = extractGuests)
            return
        }
        val moduleName = PortalClasspathSnapshots.readTrustedModuleName(path)
        if (moduleName != null) {
            state.addTrustedModule(moduleName, path, allowDuplicate = true)
            return
        }
        PortalClasspathSnapshots.rejectIfMergedUberJar(path)
        val fileName = path.fileName?.toString()
        if (includeGuests &&
            fileName != null &&
            PortalClasspathSnapshots.matchesAllowlist(fileName, state.effectiveAllowlist())
        ) {
            addGuestIfAbsent(state, path, identity = null)
        }
    }

    private fun ensureContractCodeSource(
        contract: Class<*>,
        state: PortalClasspathResolutionState,
    ) {
        val uri = codeSourceUriOrNull(contract) ?: return
        val springBootArchive = PortalClasspathSnapshots.parseSpringBootArchivePath(uri)
        if (springBootArchive != null) {
            PortalClasspathSnapshots.extractFromSpringBootArchive(springBootArchive, state, includeGuests = true)
        } else {
            val path = uriToPathOrNull(uri)?.let { PortalClasspathModules.canonicalizeIfExistsForPolicy(it, state.strictMode) }
            if (path != null) addGuestCodeSource(path, state)
        }
    }

    private fun ensureImplementationCodeSource(
        implementationClassName: String,
        candidates: List<DiscoveredCandidate>,
        state: PortalClasspathResolutionState,
    ) {
        val classResourcePath = "${implementationClassName.replace('.', '/')}.class"
        if (state.guestEntries.any { PortalClasspathModules.jarContainsClassEntry(it, classResourcePath) }) {
            return
        }
        val matchedPath =
            candidates
                .asSequence()
                .filterIsInstance<DiscoveredCandidate.PathEntry>()
                .mapNotNull { PortalClasspathModules.canonicalizeIfExistsForPolicy(it.path, state.strictMode) }
                .firstOrNull { containsImplementationClass(it, classResourcePath, state.strictMode) }
        if (matchedPath != null) {
            addGuestCodeSource(matchedPath, state)
        }
    }

    private fun addGuestCodeSource(
        path: Path,
        state: PortalClasspathResolutionState,
    ) {
        if (Files.isDirectory(path, NOFOLLOW_LINKS)) {
            val snapshot = PortalClasspathSnapshots.snapshotDirectory(path, state.cache.requireDir(), state.strictMode, state.trust, state.currentUid)
            addGuestIfAbsent(state, snapshot.path, snapshot.identity)
            state.discoveredAllowlist.addAll(PortalClasspathModules.readWorkerDepsFromDirectory(path, state.strictMode))
            snapshotSiblingBuildDirectories(path, state)
        } else if (Files.isRegularFile(path, NOFOLLOW_LINKS) && PortalClasspathSnapshots.isJarFileName(path)) {
            if (PortalClasspathSnapshots.isSpringBootArchive(path)) {
                PortalClasspathSnapshots.extractFromSpringBootArchive(path, state, includeGuests = true)
            } else {
                PortalClasspathSnapshots.rejectIfMergedUberJar(path)
                if (PortalClasspathSnapshots.readTrustedModuleName(path) == null) {
                    state.discoveredAllowlist.addAll(PortalClasspathModules.readWorkerDepsFromJar(path))
                    addGuestIfAbsent(state, path, identity = null)
                }
            }
        }
    }

    private fun discoverClassLoaderWorkerDeps(
        classLoader: ClassLoader?,
        state: PortalClasspathResolutionState,
    ) {
        if (classLoader == null) return
        try {
            val resources = classLoader.getResources(WORKER_DEPS_RESOURCE)
            while (resources.hasMoreElements()) {
                resources.nextElement().openStream().use { stream ->
                    state.discoveredAllowlist.addAll(PortalClasspathSnapshots.parseWorkerDepsAllowlist(stream))
                }
            }
        } catch (_: IOException) {
            // Unreadable optional classpath resources are ignored; explicit entries still fail closed.
        }
    }

    internal fun candidateBuildSiblingDirectories(contractOutputDir: Path): List<Path> = buildSiblingGroup(contractOutputDir)?.siblings.orEmpty()

    private fun snapshotSiblingBuildDirectories(
        contractOutputDir: Path,
        state: PortalClasspathResolutionState,
    ) {
        val group = buildSiblingGroup(contractOutputDir) ?: return
        if (!isTrustedExistingDirectory(group.verifiedRoot, state)) return
        val eligibleSiblings =
            group.siblings
                .asSequence()
                .filter { isTrustedExistingDirectory(it, state) }
                .mapNotNull { PortalClasspathModules.canonicalizeIfExistsForPolicy(it, state.strictMode) }
                .filterNot(PortalClasspathModules::directoryContainsTrustedRuntimeMarkers)
        for (canonicalSibling in eligibleSiblings) {
            state.discoveredAllowlist.addAll(PortalClasspathModules.readWorkerDepsFromDirectory(canonicalSibling, state.strictMode))
            val snapshot =
                PortalClasspathSnapshots.snapshotDirectory(
                    canonicalSibling,
                    state.cache.requireDir(),
                    state.strictMode,
                    state.trust,
                    state.currentUid,
                )
            addGuestIfAbsent(state, snapshot.path, snapshot.identity)
        }
    }

    private fun addGuestIfAbsent(
        state: PortalClasspathResolutionState,
        path: Path,
        identity: FileIdentity?,
    ) {
        val realPath = path.toRealPath()
        val alreadyListed =
            state.trustedByModule.values.any { it.toRealPath() == realPath } ||
                state.guestEntries.any { Files.exists(it) && it.toRealPath() == realPath }
        if (!alreadyListed) {
            state.guestEntries.add(path)
            if (identity != null) state.pinned[path] = identity
        }
    }

    private fun requireAllModulesPresent(state: PortalClasspathResolutionState) {
        val missing = PortalWorkerModulePath.REQUIRED_MODULES - state.trustedByModule.keys
        require(missing.isEmpty()) {
            val workerHint =
                if (PortalWorkerModulePath.WORKER_MODULE in missing) {
                    " Add the worker dependency: Gradle runtimeOnly(\"dev.mazewall:portals-worker:<version>\") " +
                        "(or project(\":portals:worker\")) / Maven <artifactId>portals-worker</artifactId> (<scope>runtime</scope>)."
                } else {
                    ""
                }
            "Portals.isolate could not locate required worker runtime module JARs (${missing.sorted().joinToString()}); " +
                "include them in PortalIsolateConfig.workerClasspath or ship them as separate named JPMS module JARs.$workerHint"
        }
    }

    private fun autoDiscoveredCandidates(contract: Class<*>?): List<DiscoveredCandidate> {
        val candidates = ArrayList<DiscoveredCandidate>()
        for (type in anchorClasses(contract)) {
            val uri = codeSourceUriOrNull(type) ?: continue
            val springBootArchive = PortalClasspathSnapshots.parseSpringBootArchivePath(uri)
            if (springBootArchive != null) {
                candidates.add(DiscoveredCandidate.SpringBootArchive(springBootArchive))
            } else {
                uriToPathOrNull(uri)?.let { candidates.add(DiscoveredCandidate.PathEntry(it, fromAnchor = true)) }
            }
        }
        addClassLoaderUrls(contract?.classLoader, candidates)
        splitPathProperty("jdk.module.path", candidates)
        splitPathProperty("java.class.path", candidates)
        if (System.getProperty("dev.mazewall.test") == "true") {
            splitPathProperty("dev.mazewall.portal.worker.classpath", candidates)
        }
        return candidates
    }

    private fun addClassLoaderUrls(
        classLoader: ClassLoader?,
        out: MutableList<DiscoveredCandidate>,
    ) {
        if (classLoader !is URLClassLoader) return
        for (url in classLoader.urLs) {
            val uri =
                try {
                    url.toURI()
                } catch (_: URISyntaxException) {
                    continue
                }
            val springBootArchive = PortalClasspathSnapshots.parseSpringBootArchivePath(uri)
            if (springBootArchive != null) {
                out.add(DiscoveredCandidate.SpringBootArchive(springBootArchive))
            } else {
                uriToPathOrNull(uri)?.let { out.add(DiscoveredCandidate.PathEntry(it, fromAnchor = false)) }
            }
        }
    }

    private fun splitPathProperty(
        name: String,
        out: MutableList<DiscoveredCandidate>,
    ) {
        val raw = System.getProperty(name) ?: return
        raw
            .split(File.pathSeparatorChar)
            .filter(String::isNotBlank)
            .forEach { out.add(DiscoveredCandidate.PathEntry(Path.of(it), fromAnchor = false)) }
    }
}

private data class BuildSiblingGroup(
    val verifiedRoot: Path,
    val siblings: List<Path>,
)

private fun containsImplementationClass(
    path: Path,
    classResourcePath: String,
    strictMode: Boolean,
): Boolean =
    when {
        Files.isDirectory(path, NOFOLLOW_LINKS) -> {
            val classFile = path.resolve(classResourcePath)
            if (strictMode) Files.isRegularFile(classFile, NOFOLLOW_LINKS) else Files.isRegularFile(classFile)
        }
        Files.isRegularFile(path, NOFOLLOW_LINKS) && PortalClasspathSnapshots.isJarFileName(path) ->
            !PortalClasspathSnapshots.isSpringBootArchive(path) &&
                PortalClasspathSnapshots.readTrustedModuleName(path) == null &&
                PortalClasspathModules.jarContainsClassEntry(path, classResourcePath)
        else -> false
    }

private fun buildSiblingGroup(outputDir: Path): BuildSiblingGroup? {
    val normalized = outputDir.toAbsolutePath().normalize()
    return gradleSiblingGroup(normalized)
        ?: mavenSiblingGroup(normalized)
        ?: intellijSiblingGroup(normalized)
}

private fun gradleSiblingGroup(normalized: Path): BuildSiblingGroup? {
    val sourceSet = normalized.fileName?.toString()?.takeIf(String::isNotBlank)
    val parent = normalized.parent
    val parentName = parent?.fileName?.toString()
    val buildRoot =
        when {
            (parentName == "java" || parentName == "kotlin") && parent.parent?.fileName?.toString() == "classes" ->
                parent.parent?.parent
            parentName == "resources" -> parent.parent
            else -> null
        }
    if (sourceSet == null || buildRoot == null) return null
    val sourceSets =
        when (sourceSet) {
            "main" -> listOf("main", "test")
            "test" -> listOf("test", "main")
            else -> listOf(sourceSet)
        }
    val siblings =
        buildList {
            for (set in sourceSets) {
                add(buildRoot.resolve("classes").resolve("kotlin").resolve(set))
                add(buildRoot.resolve("classes").resolve("java").resolve(set))
                add(buildRoot.resolve("resources").resolve(set))
            }
        }.filter { it != normalized }
    return BuildSiblingGroup(verifiedRoot = buildRoot, siblings = siblings)
}

private fun mavenSiblingGroup(normalized: Path): BuildSiblingGroup? {
    val leaf = normalized.fileName?.toString()
    val targetRoot = normalized.parent
    val isMaven = (leaf == "classes" || leaf == "test-classes") && targetRoot?.fileName?.toString() == "target"
    if (!isMaven) return null
    val siblings =
        listOf(
            targetRoot.resolve("classes"),
            targetRoot.resolve("test-classes"),
        ).filter { it != normalized }
    return BuildSiblingGroup(verifiedRoot = targetRoot, siblings = siblings)
}

private fun intellijSiblingGroup(normalized: Path): BuildSiblingGroup? {
    val moduleName = normalized.fileName?.toString()?.takeIf(String::isNotBlank)
    val bucket = normalized.parent
    val bucketName = bucket?.fileName?.toString()
    val outRoot = bucket?.parent
    val isIntellij = moduleName != null && (bucketName == "production" || bucketName == "test") && outRoot?.fileName?.toString() == "out"
    if (!isIntellij) return null
    val siblings =
        listOf(
            outRoot.resolve("production").resolve(moduleName),
            outRoot.resolve("test").resolve(moduleName),
        ).filter { it != normalized }
    return BuildSiblingGroup(verifiedRoot = outRoot, siblings = siblings)
}

private fun isTrustedExistingDirectory(
    dir: Path,
    state: PortalClasspathResolutionState,
): Boolean {
    if (!state.strictMode) {
        val canonical = PortalClasspathModules.canonicalizeIfExistsForPolicy(dir, strictMode = false) ?: return false
        return Files.isDirectory(canonical, NOFOLLOW_LINKS)
    }
    val rawAbsolute = dir.toAbsolutePath()
    val normalized = rawAbsolute.normalize()
    val basicOk =
        Files.isDirectory(dir, NOFOLLOW_LINKS) &&
            !hasSymlinkInChain(rawAbsolute) &&
            !hasSymlinkInChain(normalized)
    val strictOk =
        state.trust != null && UserPrivateGroupTrust.isTrustedClasspathAncestorChain(normalized, state.trust)
    return basicOk && strictOk
}

private fun hasSymlinkInChain(path: Path): Boolean {
    var current: Path? = path
    while (current != null) {
        if (Files.isSymbolicLink(current)) return true
        current = current.parent
    }
    return false
}

private fun anchorClasses(contract: Class<*>?): List<Class<*>> {
    val anchors =
        mutableListOf<Class<*>>(
            Portals::class.java,
            dev.mazewall.platform.engine.NativeEngine::class.java,
            dev.mazewall.enforcer.api.ProcessLockdown::class.java,
            Unit::class.java,
        )
    if (contract != null) anchors.add(contract)
    try {
        anchors.add(Class.forName("dev.mazewall.portal.worker.PortalWorkerMain", false, Portals::class.java.classLoader))
    } catch (_: ClassNotFoundException) {
        // Optional when :portals:worker is supplied externally via module/class path.
    }
    return anchors
}

private fun codeSourceUriOrNull(type: Class<*>): URI? =
    try {
        type.protectionDomain
            ?.codeSource
            ?.location
            ?.toURI()
    } catch (_: URISyntaxException) {
        null
    }

private fun uriToPathOrNull(uri: URI): Path? =
    try {
        Path.of(uri)
    } catch (_: IllegalArgumentException) {
        null
    }
