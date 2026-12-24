package io.mazewall.portal.internal
import io.mazewall.platform.fd.Retireable
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalInvocationEvidence
import io.mazewall.portal.PortalSubmissionLimits

/** Acquires both byte ceilings together. A live lease can only decrease. */
internal class PortalRequestByteBudget(
    private val limits: PortalSubmissionLimits = PortalSubmissionLimits(),
) {
    private val lock = Any()
    private var runtimeBytes = 0L

    fun group(): Group = Group()

    internal interface Reservation : Retireable {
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
