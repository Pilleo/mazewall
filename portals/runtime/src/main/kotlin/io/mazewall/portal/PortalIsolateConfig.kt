package io.mazewall.portal

import io.mazewall.portal.spi.PortalLaunchPreparationMode
import java.nio.file.Path

/**
 * Configuration for zero-plugin runtime isolation via [Portals.isolate].
 *
 * [workerClasspath] may contain guest/contract/implementation JARs alone (in which case the
 * 5 trusted Mazewall runtime module JARs are resolved automatically from the host module path,
 * `ProtectionDomain`, or classpath) or the combined runtime + guest JAR list.
 */
public data class PortalIsolateConfig
    @JvmOverloads
    constructor(
        public val workerClasspath: List<Path> = emptyList(),
        public val workerProfile: PortalWorkerProfile = PortalWorkerProfile(),
        public val launchProfile: PortalLaunchProfile = PortalLaunchProfile.strict(),
        public val grantRoots: PortalGrantRoots = PortalGrantRoots.empty(),
        public val limits: PortalRuntimeLimits = PortalRuntimeLimits(),
        public val options: PortalRuntimeOptions = PortalRuntimeOptions(),
        public val cgroupRoot: Path? = null,
        public val scratch: PortalScratchPolicy = PortalScratchPolicy.Disabled,
    ) {
        init {
            require(launchProfile.contract().preparationMode == PortalLaunchPreparationMode.STRICT) {
                "Portals.isolate requires PortalLaunchProfile.strict()"
            }
            require(!grantRoots.isScoped) {
                "Portals.isolate does not support scoped PortalGrantRoots"
            }
        }
    }
