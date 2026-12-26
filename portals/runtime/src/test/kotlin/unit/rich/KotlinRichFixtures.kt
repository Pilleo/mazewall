package unit.rich

import java.math.BigInteger
import java.net.URI
import java.time.Duration
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.LocalTime
import java.time.OffsetDateTime
import java.time.Period
import java.time.ZonedDateTime
import java.util.Optional

public enum class RichMode {
    ALPHA,
    BETA,
}

public data object StandaloneMarker

@JvmRecord
public data class KotlinNullableDto(
    public val label: String?,
    public val count: Int?,
    public val detail: KotlinChildDto?,
)

@JvmRecord
public data class KotlinChildDto(
    public val code: String,
)

public sealed interface KotlinOutcome {
    public data object Empty : KotlinOutcome

    @JvmRecord
    public data class Ok(
        public val value: String,
    ) : KotlinOutcome

    @JvmRecord
    public data class BigNum(
        public val amount: BigInteger,
    ) : KotlinOutcome
}

public interface KotlinRichService {
    public fun outcome(kind: Int): KotlinOutcome

    public fun nullableDto(dto: KotlinNullableDto): KotlinNullableDto

    public fun maybeText(input: String?): String?

    public fun echoRich(
        date: LocalDate,
        time: LocalTime,
        dateTime: LocalDateTime,
        offsetDateTime: OffsetDateTime,
        zonedDateTime: ZonedDateTime,
        duration: Duration,
        period: Period,
        uri: URI,
        bigInt: BigInteger,
        ints: IntArray,
        longs: LongArray,
        floats: FloatArray,
        doubles: DoubleArray,
        tags: Set<String>,
        opt: Optional<String>,
        optChild: Optional<KotlinChildDto>,
        byMode: Map<RichMode, String>,
        marker: StandaloneMarker,
        children: Set<KotlinChildDto>,
    ): KotlinRichSummary
}

@JvmRecord
public data class KotlinRichSummary(
    public val date: LocalDate,
    public val time: LocalTime,
    public val dateTime: LocalDateTime,
    public val offsetDateTime: OffsetDateTime,
    public val zonedDateTime: ZonedDateTime,
    public val duration: Duration,
    public val period: Period,
    public val uri: URI,
    public val bigInt: BigInteger,
    public val ints: IntArray,
    public val longs: LongArray,
    public val floats: FloatArray,
    public val doubles: DoubleArray,
    public val tags: Set<String>,
    public val opt: Optional<String>,
    public val optChild: Optional<KotlinChildDto>,
    public val byMode: Map<RichMode, String>,
    public val marker: StandaloneMarker,
    public val children: Set<KotlinChildDto>,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is KotlinRichSummary) return false
        return date == other.date &&
            time == other.time &&
            dateTime == other.dateTime &&
            offsetDateTime == other.offsetDateTime &&
            zonedDateTime == other.zonedDateTime &&
            duration == other.duration &&
            period == other.period &&
            uri == other.uri &&
            bigInt == other.bigInt &&
            ints.contentEquals(other.ints) &&
            longs.contentEquals(other.longs) &&
            floats.contentEquals(other.floats) &&
            doubles.contentEquals(other.doubles) &&
            tags == other.tags &&
            opt == other.opt &&
            optChild == other.optChild &&
            byMode == other.byMode &&
            marker == other.marker &&
            children == other.children
    }

    override fun hashCode(): Int = date.hashCode()
}

public class KotlinRichServiceImpl : KotlinRichService {
    override fun outcome(kind: Int): KotlinOutcome =
        when (kind) {
            0 -> KotlinOutcome.Empty
            1 -> KotlinOutcome.Ok("hello")
            else -> KotlinOutcome.BigNum(BigInteger("123456789012345678901234567890"))
        }

    override fun nullableDto(dto: KotlinNullableDto): KotlinNullableDto = dto

    override fun maybeText(input: String?): String? = input

    override fun echoRich(
        date: LocalDate,
        time: LocalTime,
        dateTime: LocalDateTime,
        offsetDateTime: OffsetDateTime,
        zonedDateTime: ZonedDateTime,
        duration: Duration,
        period: Period,
        uri: URI,
        bigInt: BigInteger,
        ints: IntArray,
        longs: LongArray,
        floats: FloatArray,
        doubles: DoubleArray,
        tags: Set<String>,
        opt: Optional<String>,
        optChild: Optional<KotlinChildDto>,
        byMode: Map<RichMode, String>,
        marker: StandaloneMarker,
        children: Set<KotlinChildDto>,
    ): KotlinRichSummary =
        KotlinRichSummary(
            date,
            time,
            dateTime,
            offsetDateTime,
            zonedDateTime,
            duration,
            period,
            uri,
            bigInt,
            ints,
            longs,
            floats,
            doubles,
            tags,
            opt,
            optChild,
            byMode,
            marker,
            children,
        )
}
