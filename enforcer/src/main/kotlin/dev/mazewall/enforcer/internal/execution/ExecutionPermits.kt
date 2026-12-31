package dev.mazewall.enforcer.internal.execution

/** Identity-keyed (`===`) capability token authenticating internal runtime operations. */
internal class RuntimeOperationsPermit

/** Identity-keyed (`===`) permit authenticating live invocation cancellation. */
internal class LiveCancellationPermit

/** Identity-keyed (`===`) token tying wait-failure observations to a specific claim attempt. */
internal class ScopingObservationToken
