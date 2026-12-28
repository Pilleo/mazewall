package consumer

fun probe() = io.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().allowFsRead("/tmp")
