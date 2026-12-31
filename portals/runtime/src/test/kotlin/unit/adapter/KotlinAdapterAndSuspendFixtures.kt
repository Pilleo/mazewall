package unit.adapter

import java.text.ParseException
import java.util.Optional
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.coroutines.suspendCoroutine

public interface AsyncGreetingService {
    public suspend fun greet(name: String): String

    public suspend fun delayed(tag: String): String

    public suspend fun ping()

    public suspend fun add(
        a: Int,
        b: Int,
    ): Int

    public suspend fun maybeEcho(value: String?): String?

    @Throws(ParseException::class)
    public suspend fun parseAsync(raw: String): String
}

public class AsyncGreetingServiceImpl : AsyncGreetingService {
    override suspend fun greet(name: String): String = "hello, $name"

    override suspend fun delayed(tag: String): String =
        suspendCoroutine { cont ->
            Thread.ofVirtual().start {
                cont.resume("delayed:$tag")
            }
        }

    override suspend fun ping() {
        // no-op
    }

    override suspend fun add(
        a: Int,
        b: Int,
    ): Int = a + b

    override suspend fun maybeEcho(value: String?): String? = value

    @Throws(ParseException::class)
    override suspend fun parseAsync(raw: String): String =
        suspendCoroutine { cont ->
            Thread.ofVirtual().start {
                cont.resumeWithException(ParseException("async parse $raw", 3))
            }
        }
}

public class ThirdPartyValue private constructor(
    public val rawToken: String,
    public val version: Int,
) {
    override fun equals(other: Any?): Boolean = other is ThirdPartyValue && rawToken == other.rawToken && version == other.version

    override fun hashCode(): Int = 31 * rawToken.hashCode() + version

    override fun toString(): String = "ThirdPartyValue($rawToken,$version)"

    public companion object {
        public fun of(
            token: String,
            version: Int,
        ): ThirdPartyValue = ThirdPartyValue(token, version)
    }
}

@JvmRecord
public data class WireRecord(
    public val token: String,
    public val version: Int,
)

@JvmRecord
public data class AdaptedEnvelope(
    public val header: String,
    public val value: ThirdPartyValue,
)

public interface AdaptedService {
    public fun echo(value: ThirdPartyValue): ThirdPartyValue

    public fun echoList(values: List<ThirdPartyValue>): List<ThirdPartyValue>

    public fun echoOptional(value: Optional<ThirdPartyValue>): Optional<ThirdPartyValue>

    public fun echoNullable(value: ThirdPartyValue?): ThirdPartyValue?

    public fun echoEnvelope(envelope: AdaptedEnvelope): AdaptedEnvelope
}

public class AdaptedServiceImpl : AdaptedService {
    override fun echo(value: ThirdPartyValue): ThirdPartyValue = value

    override fun echoList(values: List<ThirdPartyValue>): List<ThirdPartyValue> = values

    override fun echoOptional(value: Optional<ThirdPartyValue>): Optional<ThirdPartyValue> = value

    override fun echoNullable(value: ThirdPartyValue?): ThirdPartyValue? = value

    override fun echoEnvelope(envelope: AdaptedEnvelope): AdaptedEnvelope = envelope
}

public class PublicThirdPartyAdapter : dev.mazewall.portal.PortalTypeAdapter<ThirdPartyValue, WireRecord> {
    override val id: String = "public-third-party-v1"
    override val externalType: Class<ThirdPartyValue> = ThirdPartyValue::class.java
    override val wireType: Class<WireRecord> = WireRecord::class.java

    override fun toWire(value: ThirdPartyValue): WireRecord = WireRecord(value.rawToken, value.version)

    override fun fromWire(wire: WireRecord): ThirdPartyValue = ThirdPartyValue.of(wire.token, wire.version)
}
