package consumer

fun probe() = io.mazewall.enforcer.api.ContainedExecutors.newSingleThreadExecutor(io.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockProcessCreation().build())
