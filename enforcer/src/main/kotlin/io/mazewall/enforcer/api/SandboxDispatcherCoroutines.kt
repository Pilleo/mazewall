package io.mazewall.enforcer.api

import io.mazewall.enforcer.*
import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.engine.*
import io.mazewall.enforcer.state.*
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.withContext

/**
 * Extension method to execute a suspending [block] under the given [policy].
 *
 * Under the hood, this routes the execution to the [SandboxDispatcher]'s elastic
 * thread pool specific to this policy, preventing thread poisoning while allowing
 * non-blocking context switching.
 */
public suspend fun <T> SandboxDispatcher.executeSuspend(
    policy: Policy<*, *>,
    block: suspend () -> T,
): T {
    val dispatcher = policy.asDispatcher()
    return withContext(dispatcher) {
        block()
    }
}

/**
 * Converts a [Policy] into a Kotlin [CoroutineDispatcher] that is backed by
 * the [SandboxDispatcher]'s elastic thread pool for this specific policy.
 */
public fun Policy<*, *>.asDispatcher(): CoroutineDispatcher {
    // SUPPRESSION-RATIONALE: [ownership-transfer] Borrowed elastic pool owned by SandboxDispatcher singleton.
    @Suppress("MissingUseCall")
    val executor = SandboxDispatcher.getOrCreateElasticPool(this.definition)
    // SUPPRESSION-RATIONALE: [ownership-transfer] Returned non-owning dispatcher wrapper over SandboxDispatcher's cached pool.
    @Suppress("MissingUseCall")
    return executor.asCoroutineDispatcher()
}
