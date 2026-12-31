package consumer

fun probe() = dev.mazewall.enforcer.api.ContainedExecutors.installOnProcess(dev.mazewall.enforcer.api.WorkerPolicyBuilder.denyList().build())
