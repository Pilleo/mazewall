package io.mazewall.portal.wire

import io.mazewall.platform.lifecycle.MazewallInternal

/**
 * Binds the synchronous caller-thread callback channel during sequential worker dispatch.
 *
 * Workers bind this around request execution so guest handlers can yield
 * `CallbackYield` sub-frames (strictly zero FDs) and await matching `CallbackReply`
 * frames without direct transport access.
 */
@MazewallInternal
public object PortalCallbackChannel {
    private val activeCallback: ScopedValue<(ByteArray) -> ByteArray> = ScopedValue.newInstance()

    @JvmStatic
    public fun isBound(): Boolean = activeCallback.isBound

    @JvmStatic
    public fun invoke(payload: ByteArray): ByteArray {
        check(activeCallback.isBound) { "no active portal callback channel on this worker thread" }
        return activeCallback.get()(payload)
    }

    @JvmStatic
    public fun <T> withCallback(
        callback: (ByteArray) -> ByteArray,
        action: () -> T,
    ): T = ScopedValue.where(activeCallback, callback).call<T, Throwable>(action)
}
