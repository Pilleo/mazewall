package dev.mazewall.platform.seccomp.daemon

import dev.mazewall.platform.lifecycle.MazewallInternal

/**
 * Result of a reactor loop iteration.
 */
@MazewallInternal
public sealed interface LoopAction {
    public data object Continue : LoopAction

    public data object Break : LoopAction

    public data object Shutdown : LoopAction
}
