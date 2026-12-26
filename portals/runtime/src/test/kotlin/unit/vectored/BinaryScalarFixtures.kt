package unit.vectored

import java.time.Instant
import java.util.UUID

public enum class UnsortedTransportEnum { ZEBRA, ALPHA, MIDDLE }

public enum class BodyTransportEnum {
    Z {
        override fun tag(): Int = 1
    },
    A {
        override fun tag(): Int = 2
    },
    ;

    public abstract fun tag(): Int
}

public interface BinaryScalarContract {
    public fun echoUuid(id: UUID): UUID

    public fun echoInstant(at: Instant): Instant

    public fun echoEnum(mode: UnsortedTransportEnum): UnsortedTransportEnum
}
