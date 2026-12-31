package consumer

fun probe(raw: java.util.concurrent.ExecutorService) =
    dev.mazewall.enforcer.api.ContainedExecutors.wrap(raw, *arrayOf(dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockProcessCreation().build()))
