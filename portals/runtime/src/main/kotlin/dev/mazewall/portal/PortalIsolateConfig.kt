package dev.mazewall.portal

import dev.mazewall.portal.spi.PortalLaunchPreparationMode
import java.nio.file.Path

/**
 * Configuration for zero-plugin runtime isolation via [Portals.isolate].
 *
 * [workerClasspath] may contain guest/contract/implementation JARs alone (in which case the
 * 5 trusted Mazewall runtime module JARs are resolved automatically from the host module path,
 * `ProtectionDomain`, or classpath) or the combined runtime + guest JAR list.
 */
public data class PortalIsolateConfig(
    public val workerClasspath: List<Path> = emptyList(),
    public val workerProfile: PortalWorkerProfile = PortalWorkerProfile(),
    public val launchProfile: PortalLaunchProfile = PortalLaunchProfile.strict(),
    public val grantRoots: PortalGrantRoots = PortalGrantRoots.empty(),
    public val limits: PortalRuntimeLimits = PortalRuntimeLimits(),
    public val options: PortalRuntimeOptions = PortalRuntimeOptions(),
    public val cgroupRoot: Path? = null,
    public val scratch: PortalScratchPolicy = PortalScratchPolicy.Disabled,
    public val containmentPolicy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
    public val typeAdapters: List<PortalTypeAdapter<*, *>> = emptyList(),
    public val cacheDirectory: Path? = null,
    public val guestJarAllowlist: Set<String> = emptySet(),
    public val nativeImage: PortalNativeImageSpec? = null,
    public val nativeLibrary: PortalNativeLibrarySpec? = null,
    public val instanceMode: PortalInstanceMode = PortalInstanceMode.STATELESS,
    public val additionalJdkModules: Set<String> = emptySet(),
) {
        init {
            require(launchProfile.contract().preparationMode == PortalLaunchPreparationMode.STRICT) {
                "Portals.isolate requires PortalLaunchProfile.strict()"
            }
            require(!grantRoots.isScoped) {
                "Portals.isolate does not support scoped PortalGrantRoots"
            }
            require(nativeImage == null || nativeLibrary == null) {
                "Portals.isolate cannot combine PortalNativeImageSpec (Path A) with PortalNativeLibrarySpec (Path B)"
            }
            require(nativeImage == null || additionalJdkModules.isEmpty()) {
                "Portals.isolate cannot combine additionalJdkModules with PortalNativeImageSpec (Path A)"
            }
            require(nativeImage == null || typeAdapters.isEmpty()) {
                "Portals.isolate cannot combine typeAdapters with PortalNativeImageSpec (Path A)"
            }
            for (moduleName in additionalJdkModules) {
                require(moduleName in ALLOWED_ADDITIONAL_JDK_MODULES) {
                    "Disallowed or unsupported JDK module in PortalIsolateConfig.additionalJdkModules: '$moduleName' " +
                        "(allowed safe non-network/non-privileged JDK modules: ${ALLOWED_ADDITIONAL_JDK_MODULES.sorted().joinToString()})"
                }
            }
        }

        internal fun validateRuntimeRequirements() {
            if (containmentPolicy == PortalContainmentPolicy.CrossPlatformDevOnly) {
                require(cgroupRoot == null && !workerProfile.requiresCgroup) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support Linux cgroups"
                }
            }
            if (workerProfile.requiresCgroup && cgroupRoot == null && launchProfile.isolatedEndpoint == null) {
                throw PortalCgroupUnavailableException("limited portal worker profile requires a delegated cgroup root")
            }
        }

        public companion object {
            /**
             * Closed allowlist of safe, non-network, non-privileged JDK platform modules that
             * callers may request via [PortalIsolateConfig.additionalJdkModules].
             */
            public val ALLOWED_ADDITIONAL_JDK_MODULES: Set<String> =
                java.util.Set.copyOf(
                    setOf(
                        "java.sql",
                        "java.xml",
                        "java.logging",
                        "java.naming",
                        "java.desktop",
                        "java.datatransfer",
                        "java.prefs",
                        "java.transaction.xa",
                    ),
                )

            /** Returns default configuration for [Portals.isolate]. */
            @JvmStatic
            public fun defaults(): PortalIsolateConfig = PortalIsolateConfig()

            /** Creates a fluent builder for [PortalIsolateConfig]. */
            @JvmStatic
            public fun builder(): Builder = Builder()
        }

        /** Fluent Java/Kotlin builder for [PortalIsolateConfig]. */
        public class Builder internal constructor() {
            private var workerClasspath: List<Path> = emptyList()
            private var workerProfile: PortalWorkerProfile = PortalWorkerProfile()
            private var launchProfile: PortalLaunchProfile = PortalLaunchProfile.strict()
            private var grantRoots: PortalGrantRoots = PortalGrantRoots.empty()
            private var limits: PortalRuntimeLimits = PortalRuntimeLimits()
            private var options: PortalRuntimeOptions = PortalRuntimeOptions()
            private var cgroupRoot: Path? = null
            private var scratch: PortalScratchPolicy = PortalScratchPolicy.Disabled
            private var containmentPolicy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict
            private var typeAdapters: List<PortalTypeAdapter<*, *>> = emptyList()
            private var cacheDirectory: Path? = null
            private var guestJarAllowlist: Set<String> = emptySet()
            private var nativeImage: PortalNativeImageSpec? = null
            private var nativeLibrary: PortalNativeLibrarySpec? = null
            private var instanceMode: PortalInstanceMode = PortalInstanceMode.STATELESS
            private var additionalJdkModules: Set<String> = emptySet()

            public fun workerClasspath(workerClasspath: List<Path>): Builder = apply { this.workerClasspath = java.util.List.copyOf(workerClasspath) }

            public fun workerProfile(workerProfile: PortalWorkerProfile): Builder = apply { this.workerProfile = workerProfile }

            public fun launchProfile(launchProfile: PortalLaunchProfile): Builder = apply { this.launchProfile = launchProfile }

            public fun grantRoots(grantRoots: PortalGrantRoots): Builder = apply { this.grantRoots = grantRoots }

            public fun limits(limits: PortalRuntimeLimits): Builder = apply { this.limits = limits }

            public fun options(options: PortalRuntimeOptions): Builder = apply { this.options = options }

            public fun cgroupRoot(cgroupRoot: Path?): Builder = apply { this.cgroupRoot = cgroupRoot }

            public fun scratch(scratch: PortalScratchPolicy): Builder = apply { this.scratch = scratch }

            public fun containmentPolicy(containmentPolicy: PortalContainmentPolicy): Builder = apply { this.containmentPolicy = containmentPolicy }

            public fun typeAdapters(typeAdapters: List<PortalTypeAdapter<*, *>>): Builder = apply { this.typeAdapters = java.util.List.copyOf(typeAdapters) }

            public fun cacheDirectory(cacheDirectory: Path?): Builder = apply { this.cacheDirectory = cacheDirectory }

            public fun guestJarAllowlist(guestJarAllowlist: Set<String>): Builder = apply { this.guestJarAllowlist = java.util.Set.copyOf(guestJarAllowlist) }

            public fun nativeImage(nativeImage: PortalNativeImageSpec?): Builder = apply { this.nativeImage = nativeImage }

            public fun nativeLibrary(nativeLibrary: PortalNativeLibrarySpec?): Builder = apply { this.nativeLibrary = nativeLibrary }

            public fun instanceMode(instanceMode: PortalInstanceMode): Builder = apply { this.instanceMode = instanceMode }

            public fun additionalJdkModules(additionalJdkModules: Set<String>): Builder = apply { this.additionalJdkModules = java.util.Set.copyOf(additionalJdkModules) }

            public fun addJdkModule(moduleName: String): Builder = apply { this.additionalJdkModules = java.util.Set.copyOf(this.additionalJdkModules + moduleName) }

            public fun build(): PortalIsolateConfig =
                PortalIsolateConfig(
                    workerClasspath = workerClasspath,
                    workerProfile = workerProfile,
                    launchProfile = launchProfile,
                    grantRoots = grantRoots,
                    limits = limits,
                    options = options,
                    cgroupRoot = cgroupRoot,
                    scratch = scratch,
                    containmentPolicy = containmentPolicy,
                    typeAdapters = typeAdapters,
                    cacheDirectory = cacheDirectory,
                    guestJarAllowlist = guestJarAllowlist,
                    nativeImage = nativeImage,
                    nativeLibrary = nativeLibrary,
                    instanceMode = instanceMode,
                    additionalJdkModules = additionalJdkModules,
                )
        }
    }
