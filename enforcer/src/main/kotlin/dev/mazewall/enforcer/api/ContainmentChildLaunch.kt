package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.platform.MazewallException
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.seccomp.SeccompInstallationState

/**
 * Thrown when attempting to spawn a child JVM after Mazewall seccomp has already been installed
 * on the current process.
 */
public class ContainmentChildLaunchRefusedException internal constructor(
    message: String,
) : MazewallException(message)

/** Child JVM launch precondition shared by MazeWall's process owners. */
@MazewallInternal
public object ContainmentChildLaunch {
    public fun requireUnfiltered(child: String) {
        // An inherited OCI profile alone does not establish a MazeWall installation.
        val state = ContainmentStateRegistry.resolveCurrentState()
        if (state.filterDepth > 0 ||
            state.engineState is SeccompInstallationState.Verified ||
            state.engineState is SeccompInstallationState.FilterApplied
        ) {
            throw ContainmentChildLaunchRefusedException(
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
