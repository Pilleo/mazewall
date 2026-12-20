package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.internal.execution.LegacyAcquisitionEffects
import io.mazewall.enforcer.internal.execution.defaultLegacyAcquisitionEffects
import java.time.Duration

/** Shared white-box reflection helpers for tests inspecting private [ManagedRuntime] fields/constructors. */
internal object ManagedRuntimeWhiteBox {
    fun readField(
        runtime: ManagedRuntime,
        name: String,
    ): Any? = readAnyField(ManagedRuntime::class.java, runtime, name)

    private fun field(
        owner: Class<*>,
        name: String,
    ) = owner.getDeclaredField(name).apply { isAccessible = true }

    fun readAnyField(
        owner: Class<*>,
        target: Any,
        name: String,
    ): Any? = field(owner, name).get(target)

    fun setAnyField(
        owner: Class<*>,
        target: Any,
        name: String,
        value: Any?,
    ) {
        field(owner, name).set(target, value)
    }

    fun newManagedRuntime(
        profile: RuntimeProfile,
        environment: InstallationEnvironment,
        prepareTimeout: Duration,
        drainTimeout: Duration,
        effects: LegacyAcquisitionEffects = defaultLegacyAcquisitionEffects,
    ): ManagedRuntime = ManagedRuntime(profile, environment, prepareTimeout, drainTimeout, effects)
}
