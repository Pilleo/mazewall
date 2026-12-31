package dev.mazewall.enforcer.internal.execution

import dev.mazewall.platform.engine.Enrollment
import dev.mazewall.platform.engine.InstallationOwner
import dev.mazewall.platform.engine.InstallationState
import java.util.ArrayDeque
import java.util.Collections
import java.util.IdentityHashMap

internal fun containsScopingFailure(
    root: Throwable?,
    target: Throwable,
): Boolean {
    if (root == null) return false
    val seen = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
    val pending = ArrayDeque<Throwable>()
    pending.add(root)
    while (pending.isNotEmpty()) {
        val current = pending.removeLast()
        if (current === target) return true
        if (seen.add(current)) {
            current.suppressed.forEach(pending::add)
        }
    }
    return false
}

internal fun sealedMatchesOwner(
    owner: InstallationOwner,
    enrollment: Enrollment,
    sealed: InstallationOwner,
): Boolean {
    val sealedEnrollment = (sealed.state as? InstallationState.Sealed)?.enrollment
    return sealedEnrollment === enrollment &&
        sealed.capability === owner.capability &&
        sealed.process == owner.process &&
        sealed.installation == owner.installation &&
        sealed.capacity == owner.capacity
}
