package dev.mazewall.enforcer.api

import dev.mazewall.platform.syscall.Syscall

/** Callback used to authorize a supervised syscall from its JVM stack. */
public typealias ScopingHandler = (tid: Int, args: List<Any>, stack: List<StackTraceElement>) -> Boolean

/**
 * Application extension point for stack-trace-scoped containment decisions.
 * JVM-home reads required for class loading are handled by the containment runtime.
 */
public interface StacktraceScopingPolicy {
    public val handlers: Map<Syscall, ScopingHandler>
}

/** The policy with no application-defined stack-trace handlers. */
public object DefaultStacktraceScopingPolicy : StacktraceScopingPolicy {
    override val handlers: Map<Syscall, ScopingHandler> = emptyMap()
}
