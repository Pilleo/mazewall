package consumer

fun probe(raw: java.util.concurrent.ExecutorService, scoping: dev.mazewall.enforcer.api.StacktraceScopingPolicy) =
    dev.mazewall.enforcer.api.ContainedExecutors.wrap(raw, dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockProcessCreation().build(), scoping)
