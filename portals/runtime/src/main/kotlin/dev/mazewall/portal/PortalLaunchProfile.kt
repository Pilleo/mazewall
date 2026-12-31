package dev.mazewall.portal

import dev.mazewall.platform.process.JvmLaunchPreparation
import dev.mazewall.portal.internal.PortalIsolatedLauncherEndpoint
import dev.mazewall.portal.spi.PortalLaunchContract
import dev.mazewall.portal.spi.PortalLaunchPreparationMode
import dev.mazewall.portal.spi.PortalWorkerLaunchSecurity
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
 * Omitting `preparation` defaults to [strict] isolation for both zero-arg and named-arg calls.
 * Pass `preparation = null` or use [inheritedEnvironment] to explicitly opt into legacy
 * host-environment inheritance.
 */
public class PortalLaunchProfile(
    markers: Map<PortalLaunchMarker, String> = emptyMap(),
    absentMarkers: Set<PortalLaunchMarker> = emptySet(),
    forbiddenDescriptors: Set<PortalDescriptorIdentity> = emptySet(),
    public val version: Int = 2,
    preparation: JvmLaunchPreparation? = DEFAULT_STRICT_PREPARATION,
    jvmArgs: List<String> = emptyList(),
) {
    public val markers: Map<PortalLaunchMarker, String> = java.util.Map.copyOf(markers)
    public val absentMarkers: Set<PortalLaunchMarker> = java.util.Set.copyOf(absentMarkers)
    public val forbiddenDescriptors: Set<PortalDescriptorIdentity> = java.util.Set.copyOf(forbiddenDescriptors)
    public val jvmArgs: List<String> = java.util.List.copyOf(jvmArgs)
    public val preparation: JvmLaunchPreparation? =
        if (preparation === DEFAULT_STRICT_PREPARATION) StrictPortalPreparation(this.markers, this.jvmArgs) else preparation
    internal val isolatedEndpoint: PortalIsolatedLauncherEndpoint?
        get() = (preparation as? IsolatedPortalPreparation)?.endpoint

    @OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)
    internal val sealedSpawnerOverride: PortalSealedSpawner?
        get() = (preparation as? SealedSpawnerPortalPreparation)?.spawner

    /**
     * Returns a copy of this launch profile with the supplied validated JVM arguments
     * (for example safe `-D...` system properties in `STRICT` mode).
     */
    @OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)
    public fun withJvmArgs(jvmArgs: List<String>): PortalLaunchProfile {
        val copied = java.util.List.copyOf(jvmArgs)
        PortalWorkerLaunchSecurity.validateWorkerJvmArgs(copied, "PortalLaunchProfile.withJvmArgs")
        val updatedPreparation =
            when (val current = preparation) {
                is StrictPortalPreparation -> StrictPortalPreparation(markers, copied)
                is SealedSpawnerPortalPreparation -> {
                    val inner =
                        when (val delegate = current.delegate) {
                            is StrictPortalPreparation -> StrictPortalPreparation(markers, copied)
                            else -> delegate
                        }
                    SealedSpawnerPortalPreparation(current.spawner, inner)
                }
                is IsolatedPortalPreparation -> {
                    require(copied.isEmpty()) {
                        "PortalLaunchProfile.isolated(...) does not accept caller jvmArgs"
                    }
                    current
                }
                else -> current
            }
        return PortalLaunchProfile(
            markers = markers,
            absentMarkers = absentMarkers,
            forbiddenDescriptors = forbiddenDescriptors,
            version = version,
            preparation = updatedPreparation,
            jvmArgs = copied,
        ).also { val _ = it.contract() }
    }

    @dev.mazewall.enforcer.api.MazewallExperimental
    public fun withSealedSpawner(spawner: PortalSealedSpawner): PortalLaunchProfile {
        val base = (preparation as? SealedSpawnerPortalPreparation)?.delegate ?: preparation
        require(base !is IsolatedPortalPreparation) {
            "PortalSealedSpawner cannot be combined with PortalLaunchProfile.isolated(...)"
        }
        return PortalLaunchProfile(
            markers = markers,
            absentMarkers = absentMarkers,
            forbiddenDescriptors = forbiddenDescriptors,
            version = version,
            preparation = SealedSpawnerPortalPreparation(spawner, base),
            jvmArgs = jvmArgs,
        )
    }

    internal fun contract(): PortalLaunchContract {
        require(version == PortalLaunchContract.VERSION) { "unsupported required Portal launch profile version" }
        val effectivePreparation =
            (preparation as? SealedSpawnerPortalPreparation)?.delegate ?: preparation
        val mode =
            when (val selected = effectivePreparation) {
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
        private val DEFAULT_STRICT_PREPARATION: JvmLaunchPreparation = JvmLaunchPreparation { }

        /** Explicitly opts into inheriting the parent process environment (minus loader and JVM injection variables). */
        @JvmStatic
        public fun inheritedEnvironment(): PortalLaunchProfile = PortalLaunchProfile(preparation = null)

        /** Starts from an empty child environment and accepts only explicit, reviewed JVM options. */
        @JvmStatic
        @JvmOverloads
        public fun strict(
            markers: Map<PortalLaunchMarker, String> = emptyMap(),
            activeProcessorCount: Int? = null,
            jvmArgs: List<String> = emptyList(),
        ): PortalLaunchProfile {
            require(activeProcessorCount == null || activeProcessorCount > 0) { "worker active processor count must be positive" }
            require(PortalLaunchMarker.HOST_ONLY !in markers) { "host-only marker cannot be exported to a strict worker" }
            val copiedArgs = java.util.List.copyOf(jvmArgs)
            PortalWorkerLaunchSecurity.validateWorkerJvmArgs(copiedArgs, "PortalLaunchProfile.strict")
            val selected = java.util.Map.copyOf(markers)
            val args = activeProcessorCount?.let { listOf("-XX:ActiveProcessorCount=$it") }.orEmpty() + copiedArgs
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

@OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)
private class SealedSpawnerPortalPreparation(
    val spawner: PortalSealedSpawner,
    val delegate: JvmLaunchPreparation?,
) : JvmLaunchPreparation {
    override fun prepare(builder: ProcessBuilder) {
        delegate?.prepare(builder)
    }
}

public class PortalLaunchProfileUnavailableException(
    profile: String,
) : PortalIsolationException("required Portal launch profile is not configured: $profile")
