package io.mazewall.enforcer.internal.execution

/** Identity-keyed (`===`) capability token authenticating internal runtime operations. */
internal class RuntimeOperationsPermit

/** Identity-keyed (`===`) ownership key binding legacy acquisitions to their runtime control. */
internal class LegacyOwnershipKey

/** Identity-keyed (`===`) permit scoped to a single active drain cohort. */
internal class LegacyDrainPermit

/** Identity-keyed (`===`) permit authenticating live invocation cancellation. */
internal class LiveCancellationPermit

/** Identity-keyed (`===`) token tying wait-failure observations to a specific claim attempt. */
internal class ScopingObservationToken
