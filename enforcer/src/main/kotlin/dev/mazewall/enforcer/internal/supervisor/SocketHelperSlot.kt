package dev.mazewall.enforcer.internal.supervisor

/** Serializes retirement against the operation worker and forbids reuse after failed reap. */
internal class SocketHelperSlot(
    private val delegate: SocketHelper,
) : SocketHelper {
    @Volatile private var accepting = true
    private var closed = false

    override val confinedIdentity: ProcessIdentity? get() = delegate.confinedIdentity

    override fun runConfined(exchange: ConfinedHelperJob) {
        check(accepting) { "Socket helper is retiring" }
        delegate.runConfined(exchange)
    }

    override fun executeAuthority(job: TraceeAuthorityJob): SupervisorReplyEffect {
        check(accepting) { "Socket helper is retiring" }
        return delegate.executeAuthority(job)
    }

    override fun execute(
        operation: SocketOperation,
        socket: SupervisorOwnedFd,
    ): SocketHelperResult {
        check(accepting) { "Socket helper is retiring" }
        return delegate.execute(operation, socket)
    }

    @Synchronized
    override fun retire() {
        accepting = false
        if (closed) return
        delegate.retire()
        closed = true
    }
}
