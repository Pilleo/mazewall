package io.mazewall.portal

import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.process.JvmLaunchPreparation
import io.mazewall.portal.internal.PortalIsolatedLauncherEndpoint
import io.mazewall.portal.spi.PortalLaunchContract
import io.mazewall.portal.spi.PortalLaunchPreparationMode
import java.nio.file.Files
import java.nio.file.Path

/** Closed noncredential startup metadata surface; arbitrary environment names are unsupported. */
public enum class PortalLaunchMarker(
    public val environmentName: String,
) {
    APPROVED("MAZEWALL_APPROVED_MARKER"),
    HOST_ONLY("MAZEWALL_HOST_ONLY_MARKER"),
    DEPLOYMENT_REGION("MAZEWALL_DEPLOYMENT_REGION"),
}

/** Identity measured from an acquired resource, never an FD number or a closeable owner. */
public data class PortalDescriptorIdentity(
    val device: Long,
    val inode: Long,
) {
    public companion object {
        /** The operator keeps this acquired resource alive through startup; this does not acquire it. */
        @JvmStatic
        public fun measure(acquiredResource: Path): PortalDescriptorIdentity {
            val attributes = Files.readAttributes(acquiredResource, "unix:dev,ino")
            return PortalDescriptorIdentity(attributes.getValue("dev") as Long, attributes.getValue("ino") as Long)
        }
    }
}

/**
 * Immutable declared metadata/resource expectations and explicit trusted operator preparation.
 * The no-arg constructor defaults to [strict]. Use [inheritedEnvironment] to explicitly opt into
 * legacy host-environment inheritance, or [strict] to pass only explicitly selected noncredential settings.
 */
public class PortalLaunchProfile(
    markers: Map<PortalLaunchMarker, String> = emptyMap(),
    absentMarkers: Set<PortalLaunchMarker> = emptySet(),
    forbiddenDescriptors: Set<PortalDescriptorIdentity> = emptySet(),
    public val version: Int = 2,
    public val preparation: JvmLaunchPreparation? = null,
    jvmArgs: List<String> = emptyList(),
) {
    /** Defaults to strict launch isolation; use [inheritedEnvironment] to opt into inheriting the parent environment. */
    public constructor() : this(
        markers = emptyMap(),
        absentMarkers = emptySet(),
        forbiddenDescriptors = emptySet(),
        version = PortalLaunchContract.VERSION,
        preparation = StrictPortalPreparation(emptyMap(), emptyList()),
        jvmArgs = emptyList(),
    )

    public val markers: Map<PortalLaunchMarker, String> = java.util.Map.copyOf(markers)
    public val absentMarkers: Set<PortalLaunchMarker> = java.util.Set.copyOf(absentMarkers)
    public val forbiddenDescriptors: Set<PortalDescriptorIdentity> = java.util.Set.copyOf(forbiddenDescriptors)
    public val jvmArgs: List<String> = java.util.List.copyOf(jvmArgs)
    internal val isolatedEndpoint: PortalIsolatedLauncherEndpoint?
        get() = (preparation as? IsolatedPortalPreparation)?.endpoint

    internal fun contract(): PortalLaunchContract {
        require(version == PortalLaunchContract.VERSION) { "unsupported required Portal launch profile version" }
        val mode =
            when (val selected = preparation) {
                null -> PortalLaunchPreparationMode.INHERITED
                is StrictPortalPreparation -> {
                    require(selected.markers == markers && selected.jvmArgs == jvmArgs) { "strict worker launch settings do not match preparation" }
                    PortalLaunchPreparationMode.STRICT
                }
                is IsolatedPortalPreparation -> PortalLaunchPreparationMode.ISOLATED
                else -> PortalLaunchPreparationMode.OPERATOR
            }
        return PortalLaunchContract(markers, absentMarkers, forbiddenDescriptors, mode)
    }

    public companion object {
        /** Explicitly opts into inheriting the parent process environment (minus loader and JVM injection variables). */
        @JvmStatic
        public fun inheritedEnvironment(): PortalLaunchProfile = PortalLaunchProfile(preparation = null)

        /** Starts from an empty child environment and accepts only explicit, reviewed JVM options. */
        @JvmStatic
        @JvmOverloads
        public fun strict(
            markers: Map<PortalLaunchMarker, String> = emptyMap(),
            activeProcessorCount: Int? = null,
        ): PortalLaunchProfile {
            require(activeProcessorCount == null || activeProcessorCount > 0) { "worker active processor count must be positive" }
            require(PortalLaunchMarker.HOST_ONLY !in markers) { "host-only marker cannot be exported to a strict worker" }
            val selected = java.util.Map.copyOf(markers)
            val args = activeProcessorCount?.let { listOf("-XX:ActiveProcessorCount=$it") }.orEmpty()
            return PortalLaunchProfile(
                markers = selected,
                preparation = StrictPortalPreparation(selected, args),
                jvmArgs = args,
            ).also { val _ = it.contract() }
        }

        /** Requires the operator-owned launcher and its kernel-authenticated Unix socket. */
        @JvmStatic
        @JvmOverloads
        public fun isolated(
            socketPath: Path,
            expectedServiceUid: Long = 0,
            expectedServiceGid: Long = 0,
        ): PortalLaunchProfile {
            val endpoint =
                PortalIsolatedLauncherEndpoint(
                    socketPath.toAbsolutePath(),
                    expectedServiceUid,
                    expectedServiceGid,
                )
            return PortalLaunchProfile(
                preparation = IsolatedPortalPreparation(endpoint),
            ).also { val _ = it.contract() }
        }
    }
}

private class StrictPortalPreparation(
    val markers: Map<PortalLaunchMarker, String>,
    val jvmArgs: List<String>,
) : JvmLaunchPreparation {
    override fun prepare(builder: ProcessBuilder) {
        val childEnvironment = builder.environment()
        childEnvironment.clear()
        markers.forEach { (marker, value) -> childEnvironment[marker.environmentName] = value }
    }
}

private class IsolatedPortalPreparation(
    val endpoint: PortalIsolatedLauncherEndpoint,
) : JvmLaunchPreparation {
    override fun prepare(builder: ProcessBuilder) {
        builder.environment().clear()
    }
}

public class PortalLaunchProfileUnavailableException(
    profile: String,
) : PortalIsolationException("required Portal launch profile is not configured: $profile")
