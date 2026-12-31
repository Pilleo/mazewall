@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package fixture.nativeadapter

import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalCallback
import dev.mazewall.portal.PortalGrantFrom
import dev.mazewall.portal.PortalHandle
import dev.mazewall.portal.PortalInputSnapshotAdapter
import java.io.IOException
import java.io.InputStream
import java.util.Optional
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.coroutines.suspendCoroutine

public enum class NativeAdapterPriority {
    LOW,
    MEDIUM,
    URGENT,
}

public data class NativeAdapterTag(
    public val key: String,
    public val note: String?,
)

@JvmRecord
public data class NativeAdapterJvmPoint(
    public val x: Int,
    public val y: Int,
    public val label: String?,
)

public sealed interface NativeAdapterOutcome {
    public data object Empty : NativeAdapterOutcome

    public data class Rich(
        public val summary: String,
        public val priority: NativeAdapterPriority,
        public val tags: List<NativeAdapterTag>,
        public val labels: Set<String>,
        public val primary: Optional<NativeAdapterTag>,
        public val byPriority: Map<NativeAdapterPriority, @JvmSuppressWildcards List<NativeAdapterTag>>,
        public val point: NativeAdapterJvmPoint,
        public val score: Int?,
    ) : NativeAdapterOutcome
}

public open class NativeAdapterDomainException(
    message: String,
) : Exception(message)

public class NativeAdapterDetailedException(
    message: String,
) : NativeAdapterDomainException(message)

public interface NativeAdapterGenericBase<T> {
    public fun echoGeneric(value: T): T

    public fun echoGenericList(values: List<T>): List<T>
}

public interface FullKotlinNativeContract : NativeAdapterGenericBase<NativeAdapterTag> {
    public fun add(
        a: Int,
        b: Int,
    ): Int

    public fun nullableEcho(value: String?): String?

    public fun defaultGreeting(): String = "kotlin-default-v5"

    public fun transform(input: NativeAdapterOutcome): NativeAdapterOutcome

    public fun readGranted(
        @PortalGrantFrom("inputs") fd: Capability.ReadFd,
    ): String

    public fun transformBlob(
        input: PortalBlob,
        xorMask: Byte,
    ): PortalBlob

    public fun snapshotLength(
        @PortalInputSnapshotAdapter(maximumBytes = 1024) input: InputStream,
    ): Int

    @Throws(NativeAdapterDomainException::class, NativeAdapterDetailedException::class)
    public fun failChecked(mode: Int): String

    public suspend fun asyncGreet(name: String): String

    public suspend fun asyncNullable(value: String?): String?

    public suspend fun asyncPing()

    @Throws(NativeAdapterDomainException::class)
    public suspend fun asyncFail(): String

    public suspend fun overloaded(x: Int): String

    public suspend fun overloaded(x: Int?): String
}

public class FullKotlinNativeContractImpl : FullKotlinNativeContract {
    override fun echoGeneric(value: NativeAdapterTag): NativeAdapterTag = NativeAdapterTag(value.key + "!", value.note)

    override fun echoGenericList(values: List<NativeAdapterTag>): List<NativeAdapterTag> = values.reversed()

    override fun add(
        a: Int,
        b: Int,
    ): Int = a + b

    override fun nullableEcho(value: String?): String? = value?.uppercase()

    override fun transform(input: NativeAdapterOutcome): NativeAdapterOutcome =
        when (input) {
            is NativeAdapterOutcome.Empty -> NativeAdapterOutcome.Empty
            is NativeAdapterOutcome.Rich ->
                input.copy(
                    summary = "adapted:${input.summary}",
                    point = NativeAdapterJvmPoint(input.point.x + 1, input.point.y + 2, input.point.label),
                )
        }

    override fun readGranted(fd: Capability.ReadFd): String = fd.asInputStream().use { String(it.readAllBytes(), Charsets.UTF_8) }

    override fun transformBlob(
        input: PortalBlob,
        xorMask: Byte,
    ): PortalBlob {
        val raw = input.asInputStream().use { it.readAllBytes() }
        val out = ByteArray(raw.size) { idx -> (raw[idx].toInt() xor xorMask.toInt()).toByte() }
        return PortalBlob.fromBytes(out)
    }

    override fun snapshotLength(input: InputStream): Int = input.use { it.readAllBytes().size }

    override fun failChecked(mode: Int): String =
        when (mode) {
            1 -> throw NativeAdapterDetailedException("detailed-boom")
            2 -> throw NativeAdapterDomainException("base-boom")
            3 -> throw IllegalStateException("undeclared-boom")
            else -> "ok"
        }

    override suspend fun asyncGreet(name: String): String =
        suspendCoroutine { cont ->
            Thread.ofVirtual().start { cont.resume("async:$name") }
        }

    override suspend fun asyncNullable(value: String?): String? = value

    override suspend fun asyncPing() {
        // no-op
    }

    override suspend fun asyncFail(): String =
        suspendCoroutine { cont ->
            Thread.ofVirtual().start { cont.resumeWithException(NativeAdapterDomainException("async-domain-fail")) }
        }

    override suspend fun overloaded(x: Int): String = "prim:$x"

    override suspend fun overloaded(x: Int?): String = "boxed:$x"
}

public data class DeferredCheckedTag(
    public val label: String,
) {
    init {
        CONSTRUCTOR_CALLS.incrementAndGet()
    }

    public companion object {
        public val CONSTRUCTOR_CALLS: AtomicInteger = AtomicInteger(0)
    }
}

public interface DeferredDtoContract {
    public fun accept(tag: DeferredCheckedTag): String
}

public class DeferredDtoContractImpl : DeferredDtoContract {
    override fun accept(tag: DeferredCheckedTag): String = tag.label
}

@PortalHandle
public interface SampleNativeHandle : AutoCloseable {
    public fun ping(): String
}

public class SampleNativeHandleImpl : SampleNativeHandle {
    override fun ping(): String = "pong"

    override fun close() = Unit
}

public interface HandleReturningNativeContract {
    public fun open(): SampleNativeHandle
}

public class HandleReturningNativeContractImpl : HandleReturningNativeContract {
    override fun open(): SampleNativeHandle = SampleNativeHandleImpl()
}

public interface HandleParamNativeContract {
    public fun accept(handle: SampleNativeHandle): String
}

public class HandleParamNativeContractImpl : HandleParamNativeContract {
    override fun accept(handle: SampleNativeHandle): String = handle.ping()
}

public interface GenericHandleBase<T> {
    public fun openGeneric(): T
}

public interface InheritedGenericHandleContract : GenericHandleBase<SampleNativeHandle>

public class InheritedGenericHandleContractImpl : InheritedGenericHandleContract {
    override fun openGeneric(): SampleNativeHandle = SampleNativeHandleImpl()
}

public interface SuspendHandleNativeContract {
    public suspend fun openAsync(): SampleNativeHandle
}

public class SuspendHandleNativeContractImpl : SuspendHandleNativeContract {
    override suspend fun openAsync(): SampleNativeHandle = SampleNativeHandleImpl()
}

public interface NullableReadFdNativeContract {
    public fun read(fd: Capability.ReadFd?): Int
}

public class NullableReadFdNativeContractImpl : NullableReadFdNativeContract {
    override fun read(fd: Capability.ReadFd?): Int = 0
}

public interface NullableBlobNativeContract {
    public fun accept(blob: PortalBlob?): Int
}

public class NullableBlobNativeContractImpl : NullableBlobNativeContract {
    override fun accept(blob: PortalBlob?): Int = 0
}

public interface NullableTypeArgNativeContract {
    public fun accept(items: List<String?>): Int
}

public class NullableTypeArgNativeContractImpl : NullableTypeArgNativeContract {
    override fun accept(items: List<String?>): Int = items.size
}

public class CheckedCtorDto
    @Throws(IOException::class)
    constructor(
        public val value: String,
    )

public interface CheckedCtorDtoContract {
    public fun accept(dto: CheckedCtorDto): String
}

public class CheckedCtorDtoContractImpl : CheckedCtorDtoContract {
    override fun accept(dto: CheckedCtorDto): String = dto.value
}

public class MissingNoArgImpl(
    private val prefix: String,
) : DeferredDtoContract {
    override fun accept(tag: DeferredCheckedTag): String = prefix + tag.label
}

public object SingletonObjectImpl : DeferredDtoContract {
    override fun accept(tag: DeferredCheckedTag): String = tag.label
}

@PortalCallback
public interface SampleNativeCallback {
    public fun onStep(step: Int)
}

public class SampleNativeCallbackImpl : SampleNativeCallback {
    override fun onStep(step: Int) = Unit
}

public interface CallbackParamNativeContract {
    public fun run(callback: SampleNativeCallback): String
}

public class CallbackParamNativeContractImpl : CallbackParamNativeContract {
    override fun run(callback: SampleNativeCallback): String = "ok"
}
