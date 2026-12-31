package dev.mazewall.ffi.internal

import dev.mazewall.platform.lifecycle.MazewallInternal

@MazewallInternal
public interface LiveStackBridge {
    public fun enroll(
        installation: Long,
        owners: Array<Class<*>>,
        methods: Array<java.lang.reflect.Executable>,
    ): LongArray

    public fun checkSeal(
        installation: Long,
        generation: Long,
    )

    public fun prepareWorker()
}
