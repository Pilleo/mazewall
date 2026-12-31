package dev.mazewall.portal.internal
import dev.mazewall.platform.fd.Retireable
import java.util.concurrent.atomic.AtomicBoolean

internal data class PortalIsolatedWorkerCredentials(
    val uid: Long,
    val gid: Long,
) {
    init {
        require(uid > 0 && gid > 0) { "isolated worker credentials must be positive" }
    }
}

internal class PortalIsolatedLauncherCapacityException : IllegalStateException("no unused isolated worker credential is available")

/** Owns non-overlapping worker identities; callers release only after physical retirement. */
internal class PortalIsolatedCredentialPool(
    private val uidStart: Long,
    private val gidStart: Long,
    count: Int,
    private val available: (Long, Long) -> Boolean,
) {
    private val leased = BooleanArray(count)

    init {
        require(uidStart > 0 && gidStart > 0) { "isolated worker credential range must be positive" }
        require(count > 0) { "isolated worker credential range must not be empty" }
        require(uidStart + count - 1 <= Int.MAX_VALUE && gidStart + count - 1 <= Int.MAX_VALUE) {
            "isolated worker credential range exceeds Linux identity bounds"
        }
    }

    @Synchronized
    fun acquire(): PortalIsolatedCredentialLease {
        leased.indices.forEach { index ->
            if (!leased[index]) {
                val credentials = PortalIsolatedWorkerCredentials(uidStart + index, gidStart + index)
                if (available(credentials.uid, credentials.gid)) {
                    leased[index] = true
                    return PortalIsolatedCredentialLease(credentials) { release(index) }
                }
            }
        }
        throw PortalIsolatedLauncherCapacityException()
    }

    @Synchronized
    private fun release(index: Int) {
        check(leased[index]) { "isolated worker credential is not leased" }
        leased[index] = false
    }
}

internal class PortalIsolatedCredentialLease(
    val credentials: PortalIsolatedWorkerCredentials,
    private val release: () -> Unit,
) : Retireable {
    private val closed = AtomicBoolean()

    override fun retire() {
        check(closed.compareAndSet(false, true)) { "isolated worker credential lease already released" }
        release()
    }
}
