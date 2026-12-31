@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package test.callbackschema

import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalCallback
import dev.mazewall.portal.PortalHandle
import dev.mazewall.portal.PortalInputSnapshotAdapter
import java.io.IOException
import java.io.InputStream
import java.util.Optional

@PortalCallback
public fun interface ValidSamCallback {
    public fun resolve(id: String): ByteArray
}

@PortalCallback
public interface ValidMultiCallback {
    public fun isAllowed(keyId: String): Boolean

    @Throws(IOException::class)
    public fun sign(
        keyId: String,
        digest: ByteArray,
    ): ByteArray

    public fun notifyProgress(percent: Int)
}

@PortalCallback
public interface ValidMultiCallbackDifferentThrows {
    public fun isAllowed(keyId: String): Boolean

    @Throws(IllegalStateException::class)
    public fun sign(
        keyId: String,
        digest: ByteArray,
    ): ByteArray

    public fun notifyProgress(percent: Int)
}

public interface ValidCallbackContract {
    public fun run(
        input: String,
        resolver: ValidSamCallback,
        monitor: ValidMultiCallback,
    ): String
}

public interface ValidCallbackContractAltThrows {
    public fun run(
        input: String,
        resolver: ValidSamCallback,
        monitor: ValidMultiCallbackDifferentThrows,
    ): String
}

public interface PlainStatelessContract {
    public fun echo(value: String): String
}

public interface CallbackInReturn {
    public fun bad(): ValidSamCallback
}

public data class DtoHoldingCallback(
    val cb: ValidSamCallback,
)

public interface CallbackInDto {
    public fun bad(dto: DtoHoldingCallback): String
}

public interface CallbackInList {
    public fun bad(cbs: List<ValidSamCallback>): String
}

public interface CallbackInSet {
    public fun bad(cbs: Set<ValidSamCallback>): String
}

public interface CallbackInMap {
    public fun bad(cbs: Map<String, ValidSamCallback>): String
}

public interface CallbackInOptional {
    public fun bad(cb: Optional<ValidSamCallback>): String
}

public sealed interface SealedWithCallback {
    public data class Branch(
        val cb: ValidSamCallback,
    ) : SealedWithCallback
}

public interface CallbackInSealed {
    public fun bad(s: SealedWithCallback): String
}

public interface NullableCallbackParam {
    public fun bad(cb: ValidSamCallback?): String
}

@PortalCallback
public interface NestedCallbackParamCb {
    public fun bad(inner: ValidSamCallback): String
}

public interface NestedCallbackParamContract {
    public fun bad(cb: NestedCallbackParamCb): String
}

@PortalCallback
public interface NestedCallbackReturnCb {
    public fun bad(): ValidSamCallback
}

public interface NestedCallbackReturnContract {
    public fun bad(cb: NestedCallbackReturnCb): String
}

@PortalCallback
public interface GenericCallback<T> {
    public fun apply(v: T): String
}

public interface GenericCallbackContract {
    public fun bad(cb: GenericCallback<String>): String
}

@PortalCallback
public interface GenericMethodCallback {
    public fun <T> bad(x: T): String
}

public interface GenericMethodCallbackContract {
    public fun bad(cb: GenericMethodCallback): String
}

@PortalCallback
public sealed interface SealedCallback {
    public fun ping(): String

    public class Impl : SealedCallback {
        override fun ping(): String = "pong"
    }
}

public interface SealedCallbackContract {
    public fun bad(cb: SealedCallback): String
}

@PortalCallback
public interface CloseableCallback : AutoCloseable {
    public fun ping(): String
}

public interface CloseableCallbackContract {
    public fun bad(cb: CloseableCallback): String
}

@PortalCallback
@PortalHandle
public interface DualAnnotatedCallback : AutoCloseable {
    public fun ping(): String
}

public interface DualAnnotatedCallbackContract {
    public fun bad(cb: DualAnnotatedCallback): String
}

@PortalHandle
public interface HandleContractWithCallback : AutoCloseable {
    public fun bad(cb: ValidSamCallback): String
}

@PortalHandle
public interface PlainHandle : AutoCloseable {
    public fun ping(): String
}

@PortalCallback
public interface CallbackWithHandleParam {
    public fun bad(h: PlainHandle): String
}

public interface CallbackWithHandleParamContract {
    public fun bad(cb: CallbackWithHandleParam): String
}

@PortalCallback
public interface CallbackWithReadFd {
    public fun bad(fd: Capability.ReadFd): String
}

public interface CallbackWithReadFdContract {
    public fun bad(cb: CallbackWithReadFd): String
}

@PortalCallback
public interface CallbackWithBlobParam {
    public fun bad(blob: PortalBlob): String
}

public interface CallbackWithBlobParamContract {
    public fun bad(cb: CallbackWithBlobParam): String
}

@PortalCallback
public interface CallbackWithBlobReturn {
    public fun bad(): PortalBlob
}

public interface CallbackWithBlobReturnContract {
    public fun bad(cb: CallbackWithBlobReturn): String
}

@PortalCallback
public interface CallbackWithSnapshot {
    public fun bad(
        @PortalInputSnapshotAdapter(maximumBytes = 1024) input: InputStream,
    ): String
}

public interface CallbackWithSnapshotContract {
    public fun bad(cb: CallbackWithSnapshot): String
}

@PortalCallback
public interface SuspendMethodCallback {
    public suspend fun bad(x: String): String
}

public interface SuspendMethodCallbackContract {
    public fun bad(cb: SuspendMethodCallback): String
}

@PortalCallback
public interface EmptyCallback

public interface EmptyCallbackContract {
    public fun bad(cb: EmptyCallback): String
}

public interface NineCallbackSlotsContract {
    public fun bad(
        c1: ValidSamCallback,
        c2: ValidSamCallback,
        c3: ValidSamCallback,
        c4: ValidSamCallback,
        c5: ValidSamCallback,
        c6: ValidSamCallback,
        c7: ValidSamCallback,
        c8: ValidSamCallback,
        c9: ValidSamCallback,
    ): String
}

@PortalCallback
public interface FlatScalarCallback {
    public fun add(
        a: Int,
        b: Long,
    ): Long
}

public interface FlatScalarCallbackContract {
    public fun run(cb: FlatScalarCallback): Long
}
