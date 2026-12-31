package demo

import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.enforcer.api.execution.DomainLimits
import dev.mazewall.enforcer.api.execution.InProcessDomain
import dev.mazewall.enforcer.api.execution.ManagedRuntime
import java.util.concurrent.Callable

object SafeRunner {
    internal val policy =
        WorkerPolicyBuilder.denyList()
            .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
            .base(ProcessPolicyBuilder.denyList().allowNonThreadClone().blockNetwork().build())
            .build()

    fun run(payload: String) = runContained { VulnerableLogger.log(payload) }

    internal fun runContained(action: () -> String) {
        val _ = withContainedDomain { runtime, domain ->
            OwnedDemoRuntime.await(runtime.submit(domain, Callable(action)))
        }
    }

    internal fun observeRefusal(name: String, operation: ControlledOperation, action: () -> String): ScenarioResult =
        withContainedDomain { runtime, domain ->
            observeControlledRefusal(name, operation) {
                OwnedDemoRuntime.await(runtime.submit(domain, Callable(action)))
            }
        }

    private fun <T> withContainedDomain(action: (ManagedRuntime, InProcessDomain) -> T): T =
        OwnedDemoRuntime.run(ProcessPolicyBuilder.denyList().blockProcessCreation().build()) { runtime ->
            val domain = runtime.prepare(policy, DomainLimits(1, 1))
            println("\u001b[32;1m[STATUS] BEHAVIORAL PROTECTION: ACTIVE\u001b[0m")
            println("Contract: ProcessPolicyBuilder.denyList().blockProcessCreation().build() + ProcessPolicyBuilder.denyList().allowNonThreadClone().blockNetwork().build()")
            val benign = "benign demo input"
            check(OwnedDemoRuntime.await(runtime.submit(domain, Callable { VulnerableLogger.log(benign) })) == "Logged: $benign") {
                "benign logging failed on the restricted worker"
            }
            println("CONTROL: benign logging succeeds on the restricted worker")
            action(runtime, domain)
        }
}
