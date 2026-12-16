package io.mazewall.profiler.tierE.tools

/** Export first; only the complete host-side validation may authorize resource retirement. */
public object TierETrustworthySettlement {
    public fun settle(
        owner: TierETrustworthyContainerOwner,
        executionFailure: Throwable? = null,
        verify: () -> Unit,
    ) {
        var failure = executionFailure
        if (failure == null) {
            try {
                owner.export()
                verify()
                owner.retire()
                return
            } catch (
                @Suppress("TooGenericExceptionCaught")
                error: Throwable,
            ) {
                // Settlement boundary must retain container/volume on any verification or retire Throwable.
                failure = error
            }
        } else if (!owner.exportAttempted) {
            try {
                owner.export()
            } catch (
                @Suppress("TooGenericExceptionCaught")
                export: Throwable,
            ) {
                // Attach any export Throwable as suppressed without dropping primary execution failure.
                failure.addSuppressed(export)
            }
        }
        val primary = requireNotNull(failure)
        try {
            owner.retainForRecovery(primary.message.orEmpty())
        } catch (
            @Suppress("TooGenericExceptionCaught")
            cleanup: Throwable,
        ) {
            // Attach any recovery Throwable as suppressed without dropping primary settlement failure.
            primary.addSuppressed(cleanup)
        }
        throw primary
    }
}
