package io.mazewall.portal

import io.mazewall.portal.internal.PortalServiceRegistry
import io.mazewall.portal.spi.PortalServiceManifestCatalog
import io.mazewall.portal.spi.PortalWorkerArtifactCatalog
import io.mazewall.portal.spi.PosixPathTrust
import io.mazewall.portal.spi.VerifiedWorkerCache
import io.mazewall.portal.spi.WorkerBundleMaterializer
import java.nio.file.Path

/**
 * Configuration for [PortalRuntime]. The host names a worker bundle by manifest key,
 * then resolves its immutable, digest-verified artifact from generated metadata
 * (or an explicit application-provided override).
 */
public class PortalRuntimeConfig private constructor(
    builder: Builder,
) {
    public val manifests: List<PortalServiceManifest> = java.util.List.copyOf(builder.manifestsValue)
    public val workerArtifacts: Map<String, PortalWorkerArtifact> = java.util.Map.copyOf(builder.workerArtifactsValue)
    public val workerBundleCache: Path = builder.workerBundleCacheValue
    public val workerProfiles: Map<String, PortalWorkerProfile> = java.util.Map.copyOf(builder.workerProfilesValue)
    public val cgroupRoot: Path? = builder.cgroupRootValue
    public val grantRoots: PortalGrantRoots = builder.grantRootsValue
    public val limits: PortalRuntimeLimits = builder.limitsValue
    public val launchProfiles: Map<String, PortalLaunchProfile> = java.util.Map.copyOf(builder.launchProfilesValue)
    public val requiredLaunchProfiles: Set<String> = java.util.Set.copyOf(builder.requiredLaunchProfilesValue)
    public val nativeLibrary: PortalNativeLibrarySpec? = builder.nativeLibraryValue
    public val nativeLibraries: Map<String, PortalNativeLibrarySpec> = java.util.Map.copyOf(builder.nativeLibrariesValue)
    public val containmentPolicy: PortalContainmentPolicy = builder.containmentPolicyValue

    public constructor(
        manifests: List<PortalServiceManifest>,
        workerArtifacts: Map<String, PortalWorkerArtifact> = emptyMap(),
        workerBundleCache: Path = defaultCacheDirectory(),
        workerProfiles: Map<String, PortalWorkerProfile> = emptyMap(),
        cgroupRoot: Path? = null,
        grantRoots: PortalGrantRoots = PortalGrantRoots.empty(),
        limits: PortalRuntimeLimits = PortalRuntimeLimits(),
        launchProfiles: Map<String, PortalLaunchProfile> = emptyMap(),
        requiredLaunchProfiles: Set<String> = emptySet(),
        nativeLibrary: PortalNativeLibrarySpec? = null,
    ) : this(
        Builder()
            .manifests(manifests)
            .workerArtifacts(workerArtifacts)
            .workerBundleCache(workerBundleCache)
            .workerProfiles(workerProfiles)
            .cgroupRoot(cgroupRoot)
            .grantRoots(grantRoots)
            .limits(limits)
            .launchProfiles(launchProfiles)
            .requiredLaunchProfiles(requiredLaunchProfiles)
            .nativeLibrary(nativeLibrary),
    )

    init {
        this.nativeLibraries.keys.forEach { group ->
            require(group.isNotBlank()) { "portal nativeLibraries isolation group must not be blank" }
        }
    }

    /** Creates a mutable builder pre-populated with all settings from this configuration. */
    public fun toBuilder(): Builder =
        Builder()
            .manifests(manifests)
            .workerArtifacts(workerArtifacts)
            .workerBundleCache(workerBundleCache)
            .workerProfiles(workerProfiles)
            .cgroupRoot(cgroupRoot)
            .grantRoots(grantRoots)
            .limits(limits)
            .launchProfiles(launchProfiles)
            .requiredLaunchProfiles(requiredLaunchProfiles)
            .nativeLibrary(nativeLibrary)
            .nativeLibraries(nativeLibraries)
            .containmentPolicy(containmentPolicy)

    /** Computes configured capacity without resolving artifacts or opening workers. */
    public fun capacityPlan(): PortalCapacityPlan = PortalCapacityPlan.from(this)

    internal fun nativeLibrary(manifest: PortalServiceManifest): PortalNativeLibrarySpec? = nativeLibraries[manifest.isolationGroup] ?: nativeLibrary

    internal fun workerProcesses(manifest: PortalServiceManifest): Int = if (manifest.instanceMode == PortalInstanceMode.STATEFUL_SINGLETON) 1 else limits.workers

    internal fun minWorkerProcesses(manifest: PortalServiceManifest): Int = if (manifest.instanceMode == PortalInstanceMode.STATEFUL_SINGLETON) 1 else limits.minWorkers

    /** An unnamed profile defaults to strict launch isolation and the required resource contract. */
    internal fun launchProfile(manifest: PortalServiceManifest): PortalLaunchProfile =
        launchProfiles[manifest.policyProfile]
        ?: if (manifest.policyProfile in requiredLaunchProfiles) throw PortalLaunchProfileUnavailableException(manifest.policyProfile) else PortalLaunchProfile.strict()

    internal fun profile(manifest: PortalServiceManifest): PortalWorkerProfile = workerProfiles[manifest.policyProfile] ?: throw PortalWorkerProfileUnavailableException(manifest.policyProfile)

    internal fun validateProfiles() {
        PortalContainmentPolicy.requireAllowed(containmentPolicy)
        if (containmentPolicy == PortalContainmentPolicy.CrossPlatformDevOnly) {
            require(grantRoots.isEmpty) {
                "PortalContainmentPolicy.CrossPlatformDevOnly does not support non-empty PortalGrantRoots"
            }
            require(cgroupRoot == null) {
                "PortalContainmentPolicy.CrossPlatformDevOnly does not support Linux cgroups"
            }
        }
        manifests.forEach { manifest ->
            val profile = profile(manifest)
            val _ = launchProfile(manifest).contract()
            if (containmentPolicy == PortalContainmentPolicy.CrossPlatformDevOnly) {
                require(!profile.requiresCgroup) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support Linux cgroups (profile ${manifest.policyProfile})"
                }
            }
            if (profile.requiresCgroup && cgroupRoot == null && launchProfile(manifest).isolatedEndpoint == null) {
                throw PortalCgroupUnavailableException("profile ${manifest.policyProfile} requires a delegated cgroup root")
            }
        }
    }

    internal fun workerClasspath(manifest: PortalServiceManifest): String {
        val artifact =
            workerArtifacts[manifest.workerArtifact]
                ?: throw PortalWorkerArtifactUnavailableException(manifest.serviceId, manifest.workerArtifact)
        val bundle =
            WorkerBundleMaterializer.materialize(
                artifact,
                workerBundleCache,
                "${artifact.sha256.lowercase(java.util.Locale.ROOT)}\n${manifest.schemaId}",
            )
        return bundle.classpath.joinToString(java.io.File.pathSeparator) { it.toString() }
    }

    public companion object {
        private const val BASELINE_PROFILE = "portal-compute"

        /** Creates a fluent Java/Kotlin builder for [PortalRuntimeConfig]. */
        @JvmStatic
        public fun builder(): Builder = Builder()

        /** Resolves published services for the explicit fixed worker baseline and strict launch. */
        @JvmStatic
        @JvmOverloads
        public fun loadBaseline(
            loader: ClassLoader = defaultLoader(),
            workerBundleCache: Path = defaultCacheDirectory(),
            limits: PortalRuntimeLimits = PortalRuntimeLimits(),
        ): PortalRuntimeConfig = loadBaseline(loader, workerBundleCache, limits, PortalGrantRoots.empty())

        /** Resolves published services for the strict baseline with explicit file grant roots. */
        @JvmStatic
        public fun loadBaseline(
            loader: ClassLoader,
            workerBundleCache: Path,
            limits: PortalRuntimeLimits,
            grantRoots: PortalGrantRoots,
        ): PortalRuntimeConfig =
            load(
                loader = loader,
                workerBundleCache = workerBundleCache,
                workerProfiles = mapOf(BASELINE_PROFILE to PortalWorkerProfile()),
                grantRoots = grantRoots,
                limits = limits,
                launchProfiles = mapOf(BASELINE_PROFILE to PortalLaunchProfile.strict()),
                requiredLaunchProfiles = setOf(BASELINE_PROFILE),
            )

        /** Loads every generated manifest visible to the current application class loader. */
        @JvmStatic
        public fun load(
            loader: ClassLoader = defaultLoader(),
            workerArtifacts: Map<String, PortalWorkerArtifact> = emptyMap(),
            workerBundleCache: Path = defaultCacheDirectory(),
            workerProfiles: Map<String, PortalWorkerProfile> = emptyMap(),
            cgroupRoot: Path? = null,
            grantRoots: PortalGrantRoots = PortalGrantRoots.empty(),
            limits: PortalRuntimeLimits = PortalRuntimeLimits(),
            launchProfiles: Map<String, PortalLaunchProfile>,
            requiredLaunchProfiles: Set<String> = emptySet(),
        ): PortalRuntimeConfig {
            val manifests = PortalServiceRegistry(PortalServiceManifestCatalog.load(loader)).all()
            val generated = PortalWorkerArtifactCatalog.load(loader, workerBundleCache)
            generated.forEach { (key, generatedArtifact) ->
                workerArtifacts[key]?.let { explicitArtifact ->
                    require(explicitArtifact == generatedArtifact) {
                        "explicit portal worker artifact for $key differs from generated metadata"
                    }
                }
            }
            return PortalRuntimeConfig(
                manifests = manifests,
                workerArtifacts = generated + workerArtifacts,
                workerBundleCache = workerBundleCache,
                workerProfiles = workerProfiles,
                cgroupRoot = cgroupRoot,
                grantRoots = grantRoots,
                limits = limits,
                launchProfiles = launchProfiles,
                requiredLaunchProfiles = requiredLaunchProfiles,
            )
        }

        /** Retains the original load entry and Kotlin default-argument bridge. */
        @JvmStatic
        public fun load(
            loader: ClassLoader = defaultLoader(),
            workerArtifacts: Map<String, PortalWorkerArtifact> = emptyMap(),
            workerBundleCache: Path = defaultCacheDirectory(),
            workerProfiles: Map<String, PortalWorkerProfile> = emptyMap(),
            cgroupRoot: Path? = null,
            grantRoots: PortalGrantRoots = PortalGrantRoots.empty(),
            limits: PortalRuntimeLimits = PortalRuntimeLimits(),
        ): PortalRuntimeConfig = load(loader, workerArtifacts, workerBundleCache, workerProfiles, cgroupRoot, grantRoots, limits, emptyMap())

        private fun defaultLoader(): ClassLoader = Thread.currentThread().contextClassLoader ?: PortalRuntimeConfig::class.java.classLoader

        internal fun defaultCacheDirectory(): Path = resolveDefaultCacheDirectory(System.getenv("XDG_RUNTIME_DIR"), PosixPathTrust.currentUid())

        internal fun resolveDefaultCacheDirectory(
            xdgRuntimeDir: String?,
            currentUid: Long,
        ): Path {
            val trustedRuntimeDir =
                xdgRuntimeDir
                    ?.takeIf { it.isNotEmpty() }
                    ?.let(Path::of)
                    ?.takeIf { isTrustedRuntimeDirectory(it, currentUid) }
            val base =
                if (trustedRuntimeDir != null) {
                    trustedRuntimeDir.resolve("mazewall").resolve("portal-workers")
                } else {
                    Path.of("/tmp", "mazewall-portal-$currentUid", "portal-workers")
                }
            return VerifiedWorkerCache.directory(base)
        }

        private fun isTrustedRuntimeDirectory(
            candidate: Path,
            currentUid: Long,
        ): Boolean {
            if (!candidate.isAbsolute || candidate.normalize() != candidate) return false
            val snapshot = PosixPathTrust.readSnapshot(candidate) ?: return false
            return !snapshot.isSymbolicLink &&
                snapshot.isDirectory &&
                snapshot.uid == currentUid &&
                (snapshot.mode and PosixPathTrust.PERMISSION_MASK) == PosixPathTrust.PRIVATE_DIR_MODE &&
                VerifiedWorkerCache.isTrustedAncestorChain(candidate.parent, currentUid)
        }
    }

    /** Fluent Java/Kotlin builder for [PortalRuntimeConfig]. */
    public class Builder internal constructor() {
        internal var manifestsValue: List<PortalServiceManifest> = emptyList()
        internal var workerArtifactsValue: Map<String, PortalWorkerArtifact> = emptyMap()
        internal var workerBundleCacheValue: Path = defaultCacheDirectory()
        internal var workerProfilesValue: Map<String, PortalWorkerProfile> = emptyMap()
        internal var cgroupRootValue: Path? = null
        internal var grantRootsValue: PortalGrantRoots = PortalGrantRoots.empty()
        internal var limitsValue: PortalRuntimeLimits = PortalRuntimeLimits()
        internal var launchProfilesValue: Map<String, PortalLaunchProfile> = emptyMap()
        internal var requiredLaunchProfilesValue: Set<String> = emptySet()
        internal var nativeLibraryValue: PortalNativeLibrarySpec? = null
        internal var nativeLibrariesValue: Map<String, PortalNativeLibrarySpec> = emptyMap()
        internal var containmentPolicyValue: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict

        public fun manifests(manifests: List<PortalServiceManifest>): Builder = apply { this.manifestsValue = java.util.List.copyOf(manifests) }

        public fun workerArtifacts(workerArtifacts: Map<String, PortalWorkerArtifact>): Builder = apply { this.workerArtifactsValue = java.util.Map.copyOf(workerArtifacts) }

        public fun workerBundleCache(workerBundleCache: Path): Builder = apply { this.workerBundleCacheValue = workerBundleCache }

        public fun workerProfiles(workerProfiles: Map<String, PortalWorkerProfile>): Builder = apply { this.workerProfilesValue = java.util.Map.copyOf(workerProfiles) }

        public fun cgroupRoot(cgroupRoot: Path?): Builder = apply { this.cgroupRootValue = cgroupRoot }

        public fun grantRoots(grantRoots: PortalGrantRoots): Builder = apply { this.grantRootsValue = grantRoots }

        public fun limits(limits: PortalRuntimeLimits): Builder = apply { this.limitsValue = limits }

        public fun launchProfiles(launchProfiles: Map<String, PortalLaunchProfile>): Builder = apply { this.launchProfilesValue = java.util.Map.copyOf(launchProfiles) }

        public fun requiredLaunchProfiles(requiredLaunchProfiles: Set<String>): Builder = apply { this.requiredLaunchProfilesValue = java.util.Set.copyOf(requiredLaunchProfiles) }

        public fun nativeLibrary(nativeLibrary: PortalNativeLibrarySpec?): Builder = apply { this.nativeLibraryValue = nativeLibrary }

        public fun nativeLibraries(nativeLibraries: Map<String, PortalNativeLibrarySpec>): Builder = apply { this.nativeLibrariesValue = java.util.Map.copyOf(nativeLibraries) }

        public fun nativeLibrary(
            isolationGroup: String,
            nativeLibrary: PortalNativeLibrarySpec,
        ): Builder =
            apply {
                require(isolationGroup.isNotBlank()) { "portal nativeLibraries isolation group must not be blank" }
                this.nativeLibrariesValue = java.util.Map.copyOf(this.nativeLibrariesValue + (isolationGroup to nativeLibrary))
            }

        public fun containmentPolicy(containmentPolicy: PortalContainmentPolicy): Builder = apply { this.containmentPolicyValue = containmentPolicy }

        public fun build(): PortalRuntimeConfig = PortalRuntimeConfig(this)
    }
}
