@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package test.typedcallbacks

import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalCallback

public class KeyDeniedException(
    message: String,
) : Exception(message)

@PortalCallback
public fun interface AssetResolver {
    public fun resolve(id: String): ByteArray
}

@PortalCallback
public interface SigningMonitor {
    public fun isKeyAllowed(keyId: String): Boolean

    @Throws(KeyDeniedException::class)
    public fun signDigest(
        keyId: String,
        sha256: ByteArray,
    ): ByteArray

    public fun onProgress(percent: Int)
}

@PortalCallback
public fun interface EchoCallback {
    public fun ask(item: String): String
}

public interface DocumentWorkerContract {
    public fun renderAndSign(
        docId: String,
        keyId: String,
        ungrantedPath: String,
        resolver: AssetResolver,
        monitor: SigningMonitor,
    ): String

    public fun multiHop(
        count: Int,
        payloadSize: Int,
        resolver: AssetResolver,
    ): Int

    public fun swallowHostAbort(resolver: AssetResolver): String

    public fun produceBlobWithCallback(
        tag: String,
        resolver: AssetResolver,
    ): PortalBlob

    public fun escapeCallback(
        mode: String,
        resolver: AssetResolver,
    ): String

    public fun sleepMs(ms: Long): String

    public fun ping(value: String): String

    public suspend fun suspendPing(value: String): String

    public suspend fun suspendAsk(
        item: String,
        callback: EchoCallback,
    ): String
}

public interface SimpleHandleCallbackContract {
    public fun askTwo(
        first: String,
        second: String,
        callback: EchoCallback,
    ): String

    public fun askOne(
        item: String,
        callback: EchoCallback,
    ): String

    public fun ping(value: String): String
}
