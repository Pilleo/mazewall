package io.mazewall.enforcer.api

import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.platform.MazewallException
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.seccomp.SeccompInstallationState

/** Child JVM launch precondition shared by MazeWall's process owners. */
@MazewallInternal
public object ContainmentChildLaunch {
    public class Refused internal constructor(
        message: String,
    ) : MazewallException(message)

    public fun requireUnfiltered(child: String) {
        // An inherited OCI profile alone does not establish a MazeWall installation.
        val state = ContainmentStateRegistry.resolveCurrentState()
        if (state.filterDepth > 0 ||
            state.engineState is SeccompInstallationState.Verified ||
            state.engineState is SeccompInstallationState.FilterApplied
        ) {
            throw Refused(
                "Cannot spawn $child after mazewall seccomp is installed on this JVM " +
                    "(filterDepth=${state.filterDepth}). Spawn before installOnProcess.",
            )
        }
    }

    /** Order only child creation against process-wide installation. */
    public fun startUnfiltered(
        child: String,
        start: () -> Process,
    ): Process =
        ContainmentStateRegistry.withProcessReadLock {
            requireUnfiltered(child)
            start()
        }
}
