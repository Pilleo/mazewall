package io.mazewall.ffi.internal

import io.mazewall.platform.engine.NativeStackContexts
import io.mazewall.platform.engine.RuntimeSnapshot
import io.mazewall.platform.lifecycle.MazewallInternal
import java.nio.file.Path

/**
 * Module-crossing handle around package-private [LiveStackBootstrap.LiveDeploymentIdentity]
 * so `:enforcer` can drive live stack scoping without splitting `io.mazewall.ffi.internal`.
 */
@MazewallInternal
public class LiveDeploymentHandle internal constructor(
    private val raw: LiveStackBootstrap.LiveDeploymentIdentity,
) {
    public data class ArtifactEntry(
        val role: String,
        val canonicalPath: String,
    )

    public data class PinnedCorridorPlan(
        val path: Path,
        val sha256: String,
    )

    public val isClosedOnlyNoRetransform: Boolean get() =
            raw.profile() == LiveStackBootstrap.Profile.CLOSED_V1 &&
                raw.variant() == LiveStackBootstrap.Variant.ONLY &&
                raw.retransformFixture().isEmpty

    public val routeSubset: List<Int> get() = raw.routeSubset()

    public val bindingIndices: List<Int> get() = raw.bindingTargets().map { it.binding() }

    public val artifacts: List<ArtifactEntry> get() = raw.artifacts().map { ArtifactEntry(it.role(), it.canonicalPath()) }

    public val agentArtifact: Path get() = Path.of(raw.artifacts().single { it.role() == "agent" }.canonicalPath())

    public fun isSameRawIdentity(other: LiveDeploymentHandle): Boolean = raw === other.raw

    public fun pinnedCorridorPlan(): PinnedCorridorPlan? = LiveDeploymentHandles.pinnedCorridorPlan().orElse(null)

    public fun contextsFor(
        checked: RealNativeStackContexts.BootstrapResult.Checked,
        runtime: RuntimeSnapshot,
    ): NativeStackContexts = RealNativeStackContexts.contextsFor(checked, raw, runtime)

    public fun revalidate(
        checked: RealNativeStackContexts.BootstrapResult.Checked,
        runtime: RuntimeSnapshot,
    ): RealNativeStackContexts.BootstrapResult = RealNativeStackContexts.revalidate(checked, raw, runtime)

    public fun bootstrap(
        agentArtifact: Path,
        runtime: RuntimeSnapshot,
    ): NativeStackContexts = RealNativeStackContexts.bootstrap(agentArtifact, raw, runtime)

    public fun bootstrapChecked(
        agentArtifact: Path,
        runtime: RuntimeSnapshot,
    ): RealNativeStackContexts.BootstrapResult = RealNativeStackContexts.bootstrapChecked(agentArtifact, raw, runtime)

    override fun equals(other: Any?): Boolean = other is LiveDeploymentHandle && raw == other.raw

    override fun hashCode(): Int = raw.hashCode()

    public companion object {
        @JvmStatic
        public fun fromProtectedStartup(): LiveDeploymentHandle = LiveDeploymentHandles.fromProtectedStartup()
    }
}
