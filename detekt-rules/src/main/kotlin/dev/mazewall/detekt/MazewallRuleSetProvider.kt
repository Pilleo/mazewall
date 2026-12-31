package dev.mazewall.detekt

import dev.detekt.api.RuleSet
import dev.detekt.api.RuleSetId
import dev.detekt.api.RuleSetProvider

class MazewallRuleSetProvider : RuleSetProvider {
    override val ruleSetId = RuleSetId("mazewall")

    override fun instance(): RuleSet =
        RuleSet(
            ruleSetId,
            listOf(
                ::LongIfElseChain,
                ::EnumStateWithNullablePayload,
                ::MaxFileLength,
                ::PublicApiJavaInterop,
                ::PublicSynchronizedThis,
                ::ConcurrentMutableStateBudget,
                ::NoSideEffectInAtomicUpdate,
                ::NoBlockingOrNestedSynchronized,
                ::ForbiddenAmbientNativeAccess,
                ::NoEscapingConfinedSegment,
                ::NoVirtualThreadContainmentCall,
                ::MustCaptureErrnoImmediately,
                ::NoElseOnSealedWhen,
                ::FatalErrorMustPropagate,
            ),
        )
}
