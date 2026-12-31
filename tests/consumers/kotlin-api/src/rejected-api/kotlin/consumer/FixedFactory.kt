package consumer

fun probe() = dev.mazewall.enforcer.api.ContainedExecutors.newFixedThreadPool(2, dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockProcessCreation().build())
