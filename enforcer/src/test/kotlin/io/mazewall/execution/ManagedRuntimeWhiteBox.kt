package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.RuntimeProfile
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
    ): ManagedRuntime =
        ManagedRuntime::class.java
            .getDeclaredConstructor(
                RuntimeProfile::class.java,
                InstallationEnvironment::class.java,
                Duration::class.java,
                Duration::class.java,
            ).apply { isAccessible = true }
            .newInstance(profile, environment, prepareTimeout, drainTimeout)
}
