// @ref: docs/architecture/portals.md
@file:OptIn(io.mazewall.platform.lifecycle.MazewallInternal::class)

package io.mazewall.portal

import io.mazewall.portal.internal.PortalWorkerModulePath
import io.mazewall.portal.spi.ClasspathTrustContext
import io.mazewall.portal.spi.FileIdentity
import io.mazewall.portal.spi.LazyPortalCacheRoot
import io.mazewall.portal.spi.PortalClasspathResolutionState
import io.mazewall.portal.spi.PortalClasspathSnapshots
import io.mazewall.portal.spi.PosixPathTrust
import io.mazewall.portal.spi.RawPortalClasspathValidation
import io.mazewall.portal.spi.UserPrivateGroupTrust
import io.mazewall.portal.spi.VerifiedWorkerCache
import java.io.File
import java.io.InputStream
import java.net.URI
import java.net.URISyntaxException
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
 * - **Merged Shadow/Shade uber-JARs:** Fails fast with an actionable diagnostic explaining the
 *   JPMS `--module-path` vs. `--guest-classpath` native-access trust split and remediation steps.
 */
public object PortalClasspath {
    public const val WORKER_DEPS_RESOURCE: String = PortalClasspathSnapshots.WORKER_DEPS_RESOURCE
    private const val WORKER_MAIN_CLASS: String = "io.mazewall.portal.worker.PortalWorkerMain"
    private const val CACHE_DIR_PROPERTY: String = "io.mazewall.portal.cacheDir"

    /**
     * Returns the default owner-only `0700` cache directory for portal classpath snapshots.
     *
     * Uses `-Dio.mazewall.portal.cacheDir`, `$XDG_CACHE_HOME/mazewall/portal-classpath`,
     * `$user.home/.cache/mazewall/portal-classpath`, or a UID-scoped path under `java.io.tmpdir`.
     */
    @JvmStatic
    public fun defaultCacheDirectory(): Path =
        resolveDefaultCacheDirectory(
            configuredProperty = System.getProperty(CACHE_DIR_PROPERTY),
            xdgCacheHome = System.getenv("XDG_CACHE_HOME"),
            userHome = System.getProperty("user.home"),
            tmpDir = System.getProperty("java.io.tmpdir"),
            uid = PosixPathTrust.currentUid(),
        )

    internal fun resolveDefaultCacheDirectory(
        configuredProperty: String?,
        xdgCacheHome: String?,
        userHome: String?,
        tmpDir: String?,
        uid: Long,
    ): Path {
        val configured = configuredProperty?.takeIf(String::isNotBlank)?.let(Path::of)
        if (configured != null) return configured
        val xdg =
            xdgCacheHome
                ?.takeIf(String::isNotBlank)
                ?.let(Path::of)
                ?.takeIf(Path::isAbsolute)
                ?.resolve("mazewall")
                ?.resolve("portal-classpath")
                ?.takeIf { hasTrustedExistingAncestor(it, uid) }
        val home =
            userHome
                ?.takeIf(String::isNotBlank)
                ?.let(Path::of)
                ?.takeIf(Path::isAbsolute)
                ?.resolve(".cache")
                ?.resolve("mazewall")
                ?.resolve("portal-classpath")
                ?.takeIf { hasTrustedExistingAncestor(it, uid) }
        return xdg ?: home ?: resolveTmpFallbackCacheDirectory(tmpDir, uid)
    }

    private fun resolveTmpFallbackCacheDirectory(
        tmpDir: String?,
        uid: Long,
    ): Path {
        require(!tmpDir.isNullOrBlank()) {
            "java.io.tmpdir must be configured for portal classpath cache fallback"
        }
        val tmpPath = Path.of(tmpDir).toAbsolutePath()
        RawPortalClasspathValidation.requireNoSymlinkChain(tmpPath, "portalClasspathTmpDir")
        val normalizedTmp = tmpPath.normalize()
        RawPortalClasspathValidation.requireNoSymlinkChain(normalizedTmp, "portalClasspathTmpDir")
        require(VerifiedWorkerCache.isTrustedAncestorChain(normalizedTmp, uid)) {
            "portal classpath fallback temporary directory has an untrusted ancestor chain: $normalizedTmp"
        }
        val fallback = normalizedTmp.resolve("mazewall-portal-classpath-$uid")
        if (Files.exists(fallback, NOFOLLOW_LINKS)) {
            PortalClasspathSnapshots.verifyPrivateOwnerDirectory(fallback, uid, "portal classpath fallback cache directory")
        }
        return fallback
    }

    private fun hasTrustedExistingAncestor(
        candidate: Path,
        uid: Long,
    ): Boolean {
        var existing: Path? = candidate.toAbsolutePath().normalize()
        while (existing != null && !Files.exists(existing, NOFOLLOW_LINKS)) {
            existing = existing.parent
        }
        return existing != null && VerifiedWorkerCache.isTrustedAncestorChain(existing, uid)
    }

    /**
     * Resolves `--module-path` and `--guest-classpath` entries for [contract], snapshotting
     * exploded directories and selectively extracting Spring Boot `BOOT-INF/lib/` archives into
     * [cacheDirectory] backed by [VerifiedWorkerCache].
     */
    @JvmStatic
    @JvmOverloads
    public fun resolve(
        contract: Class<*>,
        configured: List<Path> = emptyList(),
        containmentPolicy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
        cacheDirectory: Path? = null,
        guestJarAllowlist: Set<String> = emptySet(),
    ): ResolvedPortalClasspath {
        val state = newState(containmentPolicy, cacheDirectory, guestJarAllowlist, contract.classLoader)
        configured.forEach { classifyConfiguredEntry(it, state) }
        if (state.trustedByModule.keys != PortalWorkerModulePath.REQUIRED_MODULES) {
            autoDiscoveredCandidates(contract).forEach { processCandidate(it, state, includeGuests = true) }
        }
        ensureContractCodeSource(contract, state)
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
        val cache = VerifiedWorkerCache.directory(cacheDirectory)
        return PortalClasspathSnapshots.snapshotDirectory(directory, cache, strictMode, trust, PosixPathTrust.currentUid()).path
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
        return PortalClasspathResolutionState(
            strictMode = strictMode,
            trust = trust,
            currentUid = PosixPathTrust.currentUid(),
            cache = LazyPortalCacheRoot(cacheDirectory ?: defaultCacheDirectory()),
            explicitAllowlist = allowlist,
            contractClassLoader = contractClassLoader,
        )
    }

    private fun classifyConfiguredEntry(
        entry: Path,
        state: PortalClasspathResolutionState,
    ) {
        PortalClasspathSnapshots.validateRawEntryChars(entry, "workerClasspath")
        val rawAbsolute = entry.toAbsolutePath()
        RawPortalClasspathValidation.requireNoSymlinkChain(rawAbsolute, "workerClasspath")
        val normalized = rawAbsolute.normalize()
        RawPortalClasspathValidation.requireNoSymlinkChain(normalized, "workerClasspath")

        if (Files.isDirectory(normalized, NOFOLLOW_LINKS)) {
            val snapshot = PortalClasspathSnapshots.snapshotDirectory(normalized, state.cache.requireDir(), state.strictMode, state.trust, state.currentUid)
            val moduleName = PortalClasspathSnapshots.readTrustedModuleName(snapshot.path)
            if (moduleName != null) {
                state.addTrustedModule(moduleName, snapshot.path, snapshot.identity)
            } else {
                state.guestEntries.add(snapshot.path)
                state.pinned[snapshot.path] = snapshot.identity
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
            state.guestEntries.add(normalized)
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
        val path = candidate.path
        if (Files.isRegularFile(path, NOFOLLOW_LINKS) && PortalClasspathSnapshots.isJarFileName(path)) {
            if (PortalClasspathSnapshots.isSpringBootArchive(path)) {
                val extractGuests =
                    includeGuests &&
                        (state.trustedByModule.keys != PortalWorkerModulePath.REQUIRED_MODULES || state.explicitAllowlist.isNotEmpty())
                PortalClasspathSnapshots.extractFromSpringBootArchive(path, state, includeGuests = extractGuests)
            } else {
                val moduleName = PortalClasspathSnapshots.readTrustedModuleName(path)
                if (moduleName != null) {
                    state.addTrustedModule(moduleName, path, allowDuplicate = true)
                } else {
                    PortalClasspathSnapshots.rejectIfMergedUberJar(path)
                }
            }
        } else if (candidate.fromAnchor && Files.isDirectory(path, NOFOLLOW_LINKS)) {
            val snapshot = PortalClasspathSnapshots.snapshotDirectory(path, state.cache.requireDir(), state.strictMode, state.trust, state.currentUid)
            val moduleName = PortalClasspathSnapshots.readTrustedModuleName(snapshot.path)
            if (moduleName != null) {
                state.addTrustedModule(moduleName, snapshot.path, snapshot.identity, allowDuplicate = true)
            }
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
            return
        }
        val path = uriToPathOrNull(uri) ?: return
        if (Files.isDirectory(path, NOFOLLOW_LINKS)) {
            val snapshot = PortalClasspathSnapshots.snapshotDirectory(path, state.cache.requireDir(), state.strictMode, state.trust, state.currentUid)
            addGuestIfAbsent(state, snapshot.path, snapshot.identity)
            snapshotSiblingBuildDirectories(path, state)
        } else if (Files.isRegularFile(path, NOFOLLOW_LINKS) && PortalClasspathSnapshots.isJarFileName(path)) {
            if (PortalClasspathSnapshots.isSpringBootArchive(path)) {
                PortalClasspathSnapshots.extractFromSpringBootArchive(path, state, includeGuests = true)
            } else {
                PortalClasspathSnapshots.rejectIfMergedUberJar(path)
                addGuestIfAbsent(state, path, identity = null)
            }
        }
    }

    internal fun candidateBuildSiblingDirectories(contractOutputDir: Path): List<Path> {
        val normalized = contractOutputDir.toAbsolutePath().normalize()
        val sourceSet = normalized.fileName?.toString()?.takeIf(String::isNotBlank)
        val langDir = normalized.parent
        val lang = langDir?.fileName?.toString()
        val classesDir = langDir?.parent
        val buildRoot = classesDir?.parent
        val isStandardLayout =
            sourceSet != null &&
                (lang == "java" || lang == "kotlin") &&
                classesDir?.fileName?.toString() == "classes" &&
                buildRoot != null
        return if (!isStandardLayout) {
            emptyList()
        } else {
            listOf(
                buildRoot.resolve("classes").resolve("kotlin").resolve(sourceSet),
                buildRoot.resolve("classes").resolve("java").resolve(sourceSet),
                buildRoot.resolve("resources").resolve(sourceSet),
            ).filter { it != normalized }
        }
    }

    private fun snapshotSiblingBuildDirectories(
        contractOutputDir: Path,
        state: PortalClasspathResolutionState,
    ) {
        val siblings = candidateBuildSiblingDirectories(contractOutputDir)
        if (siblings.isEmpty()) return
        val normalized = contractOutputDir.toAbsolutePath().normalize()
        val buildRoot = normalized.parent?.parent?.parent ?: return
        if (!isTrustedExistingDirectory(buildRoot, state)) return
        for (sibling in siblings) {
            if (!isTrustedExistingDirectory(sibling, state)) continue
            val snapshot = PortalClasspathSnapshots.snapshotDirectory(sibling, state.cache.requireDir(), state.strictMode, state.trust, state.currentUid)
            addGuestIfAbsent(state, snapshot.path, snapshot.identity)
        }
    }

    private fun isTrustedExistingDirectory(
        dir: Path,
        state: PortalClasspathResolutionState,
    ): Boolean {
        val rawAbsolute = dir.toAbsolutePath()
        val normalized = rawAbsolute.normalize()
        val basicOk =
            Files.isDirectory(dir, NOFOLLOW_LINKS) &&
                !hasSymlinkInChain(rawAbsolute) &&
                !hasSymlinkInChain(normalized)
        val strictOk =
            !state.strictMode ||
                (state.trust != null && UserPrivateGroupTrust.isTrustedClasspathAncestorChain(normalized, state.trust))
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
            "Portals.isolate could not locate required worker runtime module JARs (${missing.sorted().joinToString()}); " +
                "include them in PortalIsolateConfig.workerClasspath or ship them as separate named JPMS module JARs"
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
        splitPathProperty("jdk.module.path", candidates)
        splitPathProperty("java.class.path", candidates)
        if (System.getProperty("io.mazewall.test") == "true") {
            splitPathProperty("io.mazewall.portal.worker.classpath", candidates)
        }
        return candidates
    }

    private fun anchorClasses(contract: Class<*>?): List<Class<*>> {
        val anchors =
            mutableListOf<Class<*>>(
                Portals::class.java,
                io.mazewall.platform.engine.NativeEngine::class.java,
                io.mazewall.enforcer.api.ProcessLockdown::class.java,
                Unit::class.java,
            )
        if (contract != null) anchors.add(contract)
        try {
            anchors.add(Class.forName(WORKER_MAIN_CLASS, false, Portals::class.java.classLoader))
        } catch (_: ClassNotFoundException) {
            // Optional when :portals:worker is supplied externally via module/class path.
        }
        return anchors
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
}
