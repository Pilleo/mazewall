package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.Retireable
import java.util.concurrent.CompletableFuture

/** Routes create terminal effects; async completion carries no confined memory across threads. */
internal class SupervisorRouteExecutor(
    engine: NativeEngine,
    descriptors: TraceeDescriptorImporter,
    helpers: SocketHelperPool = SupervisorSocketHelpers.pool,
) : Retireable {
    private val open = OpenRouteExecutor(engine, descriptors)
    private val session = helpers.session()
    private val sockets = PoolSocketRouteExecutor(descriptors, session)
    private val capabilityOpen = PoolOpenRouteExecutor(descriptors, session)
    private val exec = SecureExecRouteExecutor(engine)

    context(arena: NativeArena)
    fun inject(context: SupervisorRouteContext): CompletableFuture<SupervisorReplyEffect> {
        val header = context.request.header
        return when (val plan = SupervisorInjectionPlan.create(header.nr, header.arch, header.args, context.extracted)) {
            is SupervisorInjectionPlan.Open -> {
                val arguments = SupervisorOpenPlan.create(plan.request)
                if (arguments.useCurrentWorkingDirectory) {
                    CompletableFuture.completedFuture(open.execute(plan.request, header.tid))
                } else {
                    capabilityOpen.execute(arguments, header.tid)
                }
            }
            is SupervisorInjectionPlan.Connect -> sockets.connect(header.tid, header.args[0].toInt(), plan.sockaddr)
            is SupervisorInjectionPlan.Deny -> CompletableFuture.completedFuture(SupervisorReplyEffect.Error(plan.errno))
            SupervisorInjectionPlan.Accept -> sockets.accept(
                AcceptRequest(header.tid, header.args[0].toInt(), header.args[1], header.args[2], if (header.nr == header.arch.accept4) header.args[ACCEPT_FLAGS_ARGUMENT].toInt() else 0),
            )
        }
    }

    context(arena: NativeArena)
    fun secureExec(
        context: SupervisorRouteContext,
        path: String?,
    ): SupervisorReplyEffect = exec.execute(context, path)

    override fun retire() = sockets.retire()

    fun cancel() = sockets.cancel()

    private companion object {
        const val ACCEPT_FLAGS_ARGUMENT = 3
    }
}
