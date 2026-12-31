package consumer

fun probe(raw: java.util.concurrent.ExecutorService) =
    dev.mazewall.enforcer.api.ContainedExecutors.wrapTyped(raw, dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockProcessCreation().build())
