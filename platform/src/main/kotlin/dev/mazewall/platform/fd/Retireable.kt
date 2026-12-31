package dev.mazewall.platform.fd

import dev.mazewall.platform.lifecycle.MazewallInternal

/**
 * Internal explicit-lifetime resource contract for Mazewall types whose ownership transfers out of
 * factories, spans fields, or is retired via [ResourceRetirement].
 *
 * Distinct from [AutoCloseable] so Detekt's `MissingUseCall` remains strictly enforced on JDK/OS
 * handles, `NativeArena`, and public API resources while internal ownership-transfer types use
 * explicit [retire] / [retireAfter] retirement without inflating `MissingUseCall.ignoreClass`.
 */
@MazewallInternal
public fun interface Retireable {
    /** Releases resources owned by this instance. Implementations should be idempotent. */
    public fun retire()
}

/**
 * Executes [block] with `this` [Retireable] and always calls [Retireable.retire] in `finally`,
 * merging any retirement failure fatal-first against the primary failure via [CleanupFailures].
 *
 * SUPPRESSION-RATIONALE: [cleanup-boundary] Captures primary failure (including Error) so
 * [Retireable.retire] runs on all exit paths and merges fatal precedence via CleanupFailures.
 */
@MazewallInternal
@Suppress("TooGenericExceptionCaught")
public inline fun <T : Retireable, R> T.retireAfter(block: (T) -> R): R {
    var primary: Throwable? = null
    try {
        return block(this)
    } catch (failure: Throwable) {
        primary = failure
        throw failure
    } finally {
        ResourceRetirement.retireMerging(this, primary)
    }
}
