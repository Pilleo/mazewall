package consumer

fun probe() = dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().allowFsRead("/tmp")
