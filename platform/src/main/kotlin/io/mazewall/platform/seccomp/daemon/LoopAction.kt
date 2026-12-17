package io.mazewall.platform.seccomp.daemon

/**
 * Result of a reactor loop iteration.
 */
internal sealed interface LoopAction {
    data object Continue : LoopAction

    data object Break : LoopAction

    data object Shutdown : LoopAction
}
