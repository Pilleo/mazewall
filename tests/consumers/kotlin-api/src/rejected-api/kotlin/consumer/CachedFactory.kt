package consumer

fun probe() = dev.mazewall.enforcer.api.ContainedExecutors.newCachedThreadPool(dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockProcessCreation().build())
