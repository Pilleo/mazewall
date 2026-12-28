package io.mazewall.enforcer.api

import io.mazewall.landlock.LandlockIpcScope
import io.mazewall.platform.MazewallException

/** Newly applied irreversible stages; inherited restrictions and cached CET proof are not included. */
public class InstallationProgress(
    public val processWide: Boolean,
    public val landlockApplied: Boolean,
    public val seccompApplied: Boolean,
    public val cetLocked: Boolean = false,
) {
    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is InstallationProgress &&
                    processWide == other.processWide &&
                    landlockApplied == other.landlockApplied &&
                    seccompApplied == other.seccompApplied &&
                    cetLocked == other.cetLocked
            )

    override fun hashCode(): Int = java.util.Objects.hash(processWide, landlockApplied, seccompApplied, cetLocked)

    override fun toString(): String =
        "InstallationProgress(processWide=$processWide, landlockApplied=$landlockApplied, " +
            "seccompApplied=$seccompApplied, cetLocked=$cetLocked)"
}

/** Preserves the original failure as cause and explicitly reports partial installation. */
public class PartialInstallationException(
    public val progress: InstallationProgress,
    cause: Throwable? = null,
) : MazewallException("Containment installation failed after irreversible stages: $progress", cause)

internal fun installationState(processWide: Boolean): io.mazewall.enforcer.state.ContainerState =
    if (processWide) {
        io.mazewall.enforcer.state.ContainmentStateRegistry.processState
    } else {
        io.mazewall.enforcer.state.ContainerState
            .resolveCurrentState()
    }

internal fun scopeLandlockApplied(processWide: Boolean): Boolean =
    (
        if (processWide) {
            io.mazewall.enforcer.state.ContainmentStateRegistry.processState
        } else {
            io.mazewall.enforcer.state.ContainmentStateRegistry.threadState
        }
    ).landlockPolicy != null

/** Fallback is selected once. Applied-stage marks are written only by successful native-stage publication. */
internal class InstallationAttempt(
    private val processWide: Boolean,
    private val environment: InstallationEnvironment,
    val preparedLandlock: io.mazewall.landlock.PreparedLandlock? = null,
    val requestedLandlockScope: LandlockIpcScope = LandlockIpcScope.NONE,
) {
    init {
        require(requestedLandlockScope == LandlockIpcScope.NONE || (processWide && preparedLandlock == null)) {
            "Landlock IPC scoping requires a fresh process-wide ruleset"
        }
    }

    val native get() = environment.native
    val selfVerificationEnabled get() = environment.selfVerificationEnabled
    val platform get() = environment.platform
    val fallback get() = environment.fallback
    var landlockApplied: Boolean = false
    val appliedLandlockScope: LandlockIpcScope
        get() = if (landlockApplied) requestedLandlockScope else LandlockIpcScope.NONE
    var seccompApplied: Boolean = false
    var cetLocked: Boolean = false
    var cetOutcome: CetOutcome = CetOutcome.NOT_REQUESTED

    fun snapshot(): InstallationProgress = InstallationProgress(processWide, landlockApplied, seccompApplied, cetLocked)
}
