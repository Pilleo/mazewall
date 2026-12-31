package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.seccomp.SeccompNotification
import java.io.DataInputStream
import java.io.DataOutputStream

/** Serial child interpreter. Proc/pidfd/mem/cwd handles never leave this request's scope. */
internal object TraceeAuthorityHelper {
    // SUPPRESSION-RATIONALE: Nested arena, authority and reply owners enclose the serial helper transaction so every exceptional exit releases acquired descriptors.
    fun serve(
        input: DataInputStream,
        output: DataOutputStream,
        send: (SupervisorOwnedFd) -> Unit,
    ) = serve(input, output, LinuxNative.snapshot(), send)

    fun serve(
        input: DataInputStream,
        output: DataOutputStream,
        engine: NativeEngine,
        send: (SupervisorOwnedFd) -> Unit,
    ) {
        val (notification, roots) = TraceeAuthorityProtocol.readRequest(input)
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                serveInArena(notification, roots, input, output, engine, send)
            }
        }
    }

    context(arena: NativeArena)
    private fun serveInArena(
        notification: SeccompNotification,
        roots: List<String>,
        input: DataInputStream,
        output: DataOutputStream,
        engine: NativeEngine,
        send: (SupervisorOwnedFd) -> Unit,
    ) {
        var authority: TraceeProcAuthority? = null
        try {
            var execution: TraceeAuthorityExecution? = null
            val snapshot = try {
                val acquired = TraceeProcAuthority.capture(notification.pid, engine).also { authority = it }
                TraceeAuthorityExecution(engine, acquired, notification, roots).also { execution = it }.prepare()
            } catch (failure: TraceeAuthorityFailure) {
                TraceeAuthoritySnapshot(0, null, null, SupervisorRoute.Abort(failure.errno, "authority acquisition failed"))
            }
            output.writeLong(notification.id)
            TraceeAuthorityProtocol.writeSnapshot(output, snapshot)
            val decision = TraceeAuthorityProtocol.readDecision(input)
            val authorized = decision.copy(route = TraceeAuthorityDecisionPolicy.evaluate(snapshot.route, decision.route))
            val effect = executeAuthorized(execution, authorized)
            SupervisorReplyHandoff.withHandoff(effect) {
                output.writeLong(notification.id)
                TraceeAuthorityProtocol.writeEffect(output, effect, send)
            }
        } finally {
            authority?.retire()
        }
    }

    context(arena: NativeArena)
    private fun executeAuthorized(
        execution: TraceeAuthorityExecution?,
        authorized: TraceeAuthorityDecision,
    ): SupervisorReplyEffect =
        try {
            if (authorized.route is SupervisorRoute.Abort) {
                SupervisorReplyEffect.Error(authorized.route.errno)
            } else {
                checkNotNull(execution).execute(authorized)
            }
        } catch (failure: TraceeAuthorityFailure) {
            SupervisorReplyEffect.Error(failure.errno)
        }
}
