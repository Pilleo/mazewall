package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.*
import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.engine.*
import io.mazewall.enforcer.state.*

internal sealed interface ScopingValidationState {
    public class SafeToValidate private constructor(
        public val rawStack: Array<StackTraceElement>,
        public val nr: Int,
        public val argsList: List<Any>,
    ) : ScopingValidationState {
        internal companion object {
            fun create(
                rawStack: Array<StackTraceElement>,
                nr: Int,
                argsList: List<Any>,
            ) = SafeToValidate(rawStack, nr, argsList)
        }
    }
}

internal object JvmStackInspector {
    /**
     * Inspects the target thread's stack trace and returns the appropriate type-state.
     *
     * This method must be called before invoking the scoping policy.
     */
    public fun inspect(
        nr: Int,
        argsList: List<Any>,
        targetThread: Thread?,
    ): ScopingValidationState {
        val rawStack = if (targetThread == null) emptyArray() else targetThread.stackTrace
        return ScopingValidationState.SafeToValidate.create(rawStack, nr, argsList)
    }
}
