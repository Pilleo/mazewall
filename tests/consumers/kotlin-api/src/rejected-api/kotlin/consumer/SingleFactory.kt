package consumer

fun probe() = dev.mazewall.enforcer.api.ContainedExecutors.newSingleThreadExecutor(dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockProcessCreation().build())
