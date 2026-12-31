package dev.mazewall.enforcer.state

import dev.mazewall.platform.lifecycle.MazewallInternal

/** Retained installation evidence. Thread proof is never inherited from process bookkeeping. */
@MazewallInternal
public data class InstallationEvidence(
    public val failure: Throwable? = null,
    public val cet: CetThreadProof? = null,
)

/** Native LOCK success and enabled-status verification on this exact platform thread/backend. */
@MazewallInternal
public data class CetThreadProof(
    public val nativeIdentity: Any,
    public val owner: Thread,
)
