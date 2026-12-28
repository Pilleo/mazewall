package consumer

fun probe() = io.mazewall.enforcer.api.ContainedExecutors.newFixedThreadPool(2, io.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockProcessCreation().build())
