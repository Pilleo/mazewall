package consumer

import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.PolicyState
import io.mazewall.enforcer.api.Mazewall
import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.MazewallProcess
import io.mazewall.enforcer.api.ProcAccess
import io.mazewall.enforcer.api.ProcessDegradedPolicy
import io.mazewall.enforcer.api.ProcessNetworkPolicy
import io.mazewall.enforcer.api.ProcessSandboxSpec
import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.api.execution.InProcessDomain
import io.mazewall.enforcer.api.WorkerPolicyBuilder
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.platform.syscall.Syscall
import java.nio.file.Path
import java.util.concurrent.Callable

fun callableExample(runtime: ManagedRuntime, domain: InProcessDomain): String =
    Mazewall.callContained(runtime, domain, Callable { "contained" })

fun contextAndCustomPreparation(runtime: ManagedRuntime): String {
    val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).build()
    val scoping = object : io.mazewall.enforcer.api.StacktraceScopingPolicy {
        override val handlers = emptyMap<Syscall, io.mazewall.enforcer.api.ScopingHandler>()
    }
    val domain = runtime.prepare(policy, io.mazewall.enforcer.api.execution.DomainLimits(1, 1), scoping)
    val contexts = io.mazewall.enforcer.api.execution.InvocationContextBridge {
        io.mazewall.enforcer.api.execution.InvocationContextSnapshot(mapOf("request" to "kotlin")) { AutoCloseable {} }
    }
    return Mazewall.callContained(runtime, domain, runtime.captureInvocation(domain, contexts, Callable { "declared" }))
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
        io.mazewall.enforcer.api.ProcessPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).build()
    check(baseline.allowMmapExec)
    val policy: Policy<PolicyScope.ThreadLocalOnly, PolicyState.Uncompiled> = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).apply {
        base(Policy.NO_EXEC_HOTSPOT)
        allowFsRead("/tmp/consumer-resource")
    }.build()
    check(policy.allowedFsReadPaths.size == 1)
    check(!policy.isSyscallAllowed(Syscall.EXECVE))
    val mappings = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowMmapExec(true)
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
