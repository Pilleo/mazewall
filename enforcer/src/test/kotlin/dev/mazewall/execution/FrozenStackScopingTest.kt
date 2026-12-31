package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.ScopingHandler
import dev.mazewall.enforcer.api.StacktraceScopingPolicy
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.enforcer.internal.execution.FrozenStackScoping
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals

class FrozenStackScopingTest {
    @Test
    fun `legacy augmentation uses frozen handlers without mutating original policy`() {
        val handlers = mutableMapOf<Syscall, ScopingHandler>(Syscall.OPENAT to { _, _, _ -> true })
        val scoping = object : StacktraceScopingPolicy {
            override val handlers = handlers
        }
        val frozen = FrozenStackScoping.Legacy(scoping)
        handlers.clear()
        val original = WorkerPolicyBuilder.denyList().build().definition
        val augmented = ContainedExecutors.augmentForScoping(original, frozen)
        assertEquals(SeccompAction.ACT_NOTIFY, augmented.syscallActions[Syscall.OPENAT])
        assertEquals(original.argumentRules, augmented.argumentRules)
        assertEquals(null, original.syscallActions[Syscall.OPENAT])
    }
}
