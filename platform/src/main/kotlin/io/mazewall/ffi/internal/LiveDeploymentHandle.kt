package io.mazewall.ffi.internal

import io.mazewall.platform.engine.NativeStackContexts
import io.mazewall.platform.engine.RuntimeSnapshot
import java.nio.file.Path

/**
 * Module-crossing handle around package-private [LiveStackBootstrap.LiveDeploymentIdentity]
 * so `:enforcer` can drive live stack scoping without splitting `io.mazewall.ffi.internal`.
 */
internal class LiveDeploymentHandle private constructor(
    private val raw: LiveStackBootstrap.LiveDeploymentIdentity,
) {
    internal data class ArtifactEntry(
        val role: String,
        val canonicalPath: String,
    )

    internal val isClosedOnlyNoRetransform: Boolean
        get() =
            raw.profile() == LiveStackBootstrap.Profile.CLOSED_V1 &&
                raw.variant() == LiveStackBootstrap.Variant.ONLY &&
                raw.retransformFixture().isEmpty

    internal val routeSubset: List<Int>
        get() = raw.routeSubset()

    internal val bindingIndices: List<Int>
        get() = raw.bindingTargets().map { it.binding() }

    internal val artifacts: List<ArtifactEntry>
        get() = raw.artifacts().map { ArtifactEntry(it.role(), it.canonicalPath()) }

    internal fun isSameRawIdentity(other: LiveDeploymentHandle): Boolean = raw === other.raw

    internal fun contextsFor(
        checked: RealNativeStackContexts.BootstrapResult.Checked,
        runtime: RuntimeSnapshot,
    ): NativeStackContexts = checked.contextsFor(raw, runtime)

    internal fun revalidate(
        checked: RealNativeStackContexts.BootstrapResult.Checked,
        runtime: RuntimeSnapshot,
    ): RealNativeStackContexts.BootstrapResult = checked.revalidate(raw, runtime)

    internal fun bootstrap(
        agentArtifact: Path,
        runtime: RuntimeSnapshot,
    ): NativeStackContexts = RealNativeStackContexts.bootstrap(agentArtifact, raw, runtime)

    internal fun bootstrapChecked(
        agentArtifact: Path,
        runtime: RuntimeSnapshot,
    ): RealNativeStackContexts.BootstrapResult = RealNativeStackContexts.bootstrapChecked(agentArtifact, raw, runtime)

    override fun equals(other: Any?): Boolean = other is LiveDeploymentHandle && raw == other.raw

    override fun hashCode(): Int = raw.hashCode()

    internal companion object {
        internal fun fromRaw(raw: Any): LiveDeploymentHandle {
            require(raw is LiveStackBootstrap.LiveDeploymentIdentity) { "Expected LiveDeploymentIdentity" }
            return LiveDeploymentHandle(raw)
        }
    }
}
