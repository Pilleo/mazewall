package dev.mazewall.enforcer.internal.execution

internal val noAfterDomainCommit: () -> Unit = {}

internal fun OwnedDomain.ownsThread(thread: Thread): Boolean = threads.any { it === thread }

internal fun domainResourcesRetired(
    lock: Any,
    directResult: Boolean,
    checkRetired: (Boolean) -> Boolean,
): Boolean = synchronized(lock) { checkRetired(directResult) }

internal fun requireSupportedScopingStart(scoping: FrozenStackScoping) {
    when (scoping) {
        is FrozenStackScoping.Legacy -> Unit
        is FrozenStackScoping.Live -> throw UnsupportedOperationException("Live stack scoping dispatcher is not available")
    }
}
