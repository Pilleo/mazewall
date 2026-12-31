package dev.mazewall.enforcer.api

import dev.mazewall.platform.engine.NativeStackContextProvider
import dev.mazewall.platform.engine.NativeStackContexts

/** Explicit opt-in only; the ordinary mock continues to advertise no live capability. */
internal class MockNativeStackContexts(
    override val stackContexts: NativeStackContexts,
) : MockNativeEngine(),
    NativeStackContextProvider
