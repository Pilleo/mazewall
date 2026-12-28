package consumer

fun probe() = io.mazewall.enforcer.api.ContainedExecutors.installOnProcess(io.mazewall.enforcer.api.WorkerPolicyBuilder.denyList().build())
