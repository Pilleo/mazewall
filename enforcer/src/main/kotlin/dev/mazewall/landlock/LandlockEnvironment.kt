package dev.mazewall.landlock

import dev.mazewall.enforcer.api.Platform
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine

/**
 * Dependency-injection seam encapsulating ambient OS, JVM classpath, fallback, and native-engine
 * state consulted by [Landlock] so host unit tests do not need to mutate global singletons.
 */
internal data class LandlockEnvironment(
    val native: NativeEngine,
    val osName: String,
    val javaHome: String?,
    val classpath: String?,
    val modulePath: String?,
    val fallback: Platform.FallbackBehavior,
) {
    companion object {
        fun current(): LandlockEnvironment =
            LandlockEnvironment(
                native = LinuxNative.snapshot(),
                osName = System.getProperty("os.name") ?: "",
                javaHome = System.getProperty("java.home"),
                classpath = System.getProperty("java.class.path"),
                modulePath = System.getProperty("jdk.module.path"),
                fallback = Platform.configuredFallback(),
            )
    }
}

internal fun Landlock.isSupported(environment: LandlockEnvironment): Boolean = isSupported(environment.osName, environment.native)
