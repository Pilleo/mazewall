package io.mazewall.platform.seccomp.daemon

import io.mazewall.platform.lifecycle.MazewallInternal

/**
 * Result of a reactor loop iteration.
 */
@MazewallInternal
public sealed interface LoopAction {
    public data object Continue : LoopAction

    public data object Break : LoopAction

    public data object Shutdown : LoopAction
}
