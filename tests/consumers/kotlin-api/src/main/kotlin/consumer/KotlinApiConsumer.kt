package consumer

import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.PolicyState
import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.MazewallProcess
import dev.mazewall.enforcer.api.ProcAccess
import dev.mazewall.enforcer.api.ProcessDegradedPolicy
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.ProcessSandboxSpec
import dev.mazewall.enforcer.api.execution.ManagedRuntime
import dev.mazewall.enforcer.api.execution.InProcessDomain
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.platform.syscall.Syscall
import java.nio.file.Path
import java.util.concurrent.Callable

fun callableExample(runtime: ManagedRuntime, domain: InProcessDomain): String =
    domain.call(Callable { "contained" })

fun contextAndCustomPreparation(runtime: ManagedRuntime): String {
    val policy = WorkerPolicyBuilder.denyList().build()
    val scoping = object : dev.mazewall.enforcer.api.StacktraceScopingPolicy {
        override val handlers = emptyMap<Syscall, dev.mazewall.enforcer.api.ScopingHandler>()
    }
    val domain = runtime.prepare(policy, dev.mazewall.enforcer.api.execution.DomainLimits(1, 1), scoping)
    val contexts = dev.mazewall.enforcer.api.execution.InvocationContextBridge {
        dev.mazewall.enforcer.api.execution.InvocationContextSnapshot(mapOf("request" to "kotlin")) { AutoCloseable {} }
    }
    return domain.call(runtime.captureInvocation(domain, contexts, Callable { "declared" }))
}

@OptIn(MazewallExperimental::class)
fun buildSubprocessSpecExample(): ProcessSandboxSpec =
    MazewallProcess
        .builder(Path.of("/bin/true"))
        .networkPolicy(ProcessNetworkPolicy.DenyAll)
        .procAccess(ProcAccess.NONE)
        .degradedPolicy(ProcessDegradedPolicy.STRICT)
        .buildSpec()

@OptIn(MazewallExperimental::class)
fun main() {
    val baseline: Policy<PolicyScope.ProcessWideSafe, PolicyState.Uncompiled> =
        dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().build()
    check(baseline.allowMmapExec)
    val policy: Policy<PolicyScope.ThreadLocalOnly, PolicyState.Uncompiled> = WorkerPolicyBuilder.denyList().apply {
        base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
        allowFsRead("/tmp/consumer-resource")
    }.build()
    check(policy.allowedFsReadPaths.size == 1)
    check(!policy.isSyscallAllowed(Syscall.EXECVE))
    val mappings = WorkerPolicyBuilder.denyList().allowMmapExec(true)
    val enabled = mappings.build()
    mappings.allowMmapExec(false)
    check(enabled.allowMmapExec)
    check(!mappings.build().allowMmapExec)
    val subprocessSpec = buildSubprocessSpecExample()
    check(subprocessSpec.command == listOf("/bin/true"))
    val proxySpec =
        MazewallProcess
            .builder(Path.of("/bin/true"))
            .networkPolicy(ProcessNetworkPolicy.PreConnectedProxy.SocketPair)
            .buildSpec()
    check(proxySpec.networkPolicy == ProcessNetworkPolicy.PreConnectedProxy.SocketPair)
    check(ProcessNetworkPolicy.PreConnectedProxy.CHILD_FD == 3)
    println("Packaged Kotlin policy construction passed.")
}
