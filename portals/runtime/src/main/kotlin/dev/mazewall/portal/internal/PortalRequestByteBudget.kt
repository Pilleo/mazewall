package dev.mazewall.portal.internal
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalSubmissionLimits

/** Acquires both byte ceilings together. Leases grow explicitly on encoder buffer expansion and shrink to exact size. */
internal class PortalRequestByteBudget(
    private val limits: PortalSubmissionLimits = PortalSubmissionLimits(),
) {
    private val lock = Any()
    private var runtimeBytes = 0L

    fun group(): Group = Group()

    internal interface Reservation : Retireable {
        fun expandTo(bytes: Long)

        fun shrinkTo(bytes: Long)
    }

    internal inner class Group {
        private var groupBytes = 0L

        fun reserve(bytes: Long): Reservation =
            synchronized(lock) {
                require(bytes >= 0)
                if (bytes > limits.maxRetainedRequestBytes - groupBytes || bytes > limits.maxRuntimeRequestBytes - runtimeBytes) {
                    throw PortalCallException("Portal request byte budget exhausted", PortalInvocationEvidence.NOT_STARTED)
                }
                val reservation = GroupReservation(bytes)
                groupBytes += bytes
                runtimeBytes += bytes
                reservation
            }

        private inner class GroupReservation(
            private var reserved: Long,
        ) : Reservation {
            override fun expandTo(bytes: Long) {
                synchronized(lock) {
                    require(bytes >= 0L) { "Portal request byte reservation must not be negative" }
                    if (bytes <= reserved) return
                    val delta = bytes - reserved
                    if (delta > limits.maxRetainedRequestBytes - groupBytes || delta > limits.maxRuntimeRequestBytes - runtimeBytes) {
                        throw PortalCallException("Portal request byte budget exhausted", PortalInvocationEvidence.NOT_STARTED)
                    }
                    reserved = bytes
                    groupBytes += delta
                    runtimeBytes += delta
                }
            }

            override fun shrinkTo(bytes: Long) {
                synchronized(lock) {
                    require(bytes in 0..reserved) { "Portal request byte reservation may only shrink" }
                    val released = reserved - bytes
                    reserved = bytes
                    groupBytes -= released
                    runtimeBytes -= released
                }
            }

            override fun retire() {
                shrinkTo(0)
            }
        }
    }
}
