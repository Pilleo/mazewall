package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.api.StacktraceScopingPolicy
import dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap

internal sealed interface FrozenStackScoping {
    class Legacy(
        policy: StacktraceScopingPolicy,
    ) : FrozenStackScoping {
        private val captured = java.util.Map.copyOf(policy.handlers)
        val policy: StacktraceScopingPolicy = object : StacktraceScopingPolicy {
            override val handlers = captured
        }
    }

    class Live(
        val bootstrap: OwnedStackScopingBootstrap,
    ) : FrozenStackScoping
}
