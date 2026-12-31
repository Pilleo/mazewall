package dev.mazewall.platform.fd

import dev.mazewall.platform.lifecycle.MazewallInternal

/**
 * A native close(2) result failed; the integer may already be reused and must never be
 * retried. Internal to Mazewall modules under the [MazewallInternal] contract.
 */
@MazewallInternal
public class NativeCloseFailure
    @MazewallInternal
    public constructor(
        message: String,
    ) : IllegalStateException(message)
