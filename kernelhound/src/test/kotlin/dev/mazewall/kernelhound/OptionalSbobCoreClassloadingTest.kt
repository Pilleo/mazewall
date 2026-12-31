package dev.mazewall.kernelhound

import dev.mazewall.enforcer.api.ProcessLockdown
import dev.mazewall.kernelhound.api.BarrierTimeoutException
import dev.mazewall.kernelhound.api.ContentionBudgetSpec
import dev.mazewall.kernelhound.api.FaultNotTriggeredException
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelFaultErrno
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.ProfilerAssertionError
import dev.mazewall.kernelhound.api.SbobAssertionError
import dev.mazewall.kernelhound.api.ScopedProfiler
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatchers
import dev.mazewall.kernelhound.internal.sbob.TestObservationRecorder
import dev.mazewall.kernelhound.internal.testing.preloadPackageClasses
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.profiler.api.MazewallProfiler
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import java.net.URL
import java.net.URLClassLoader

class OptionalSbobCoreClassloadingTest {
    @Test
    fun `core KernelHound and ScopedProfiler load and prewarm without optional sbob portal coroutines or junit launcher`() {
        val urls =
            listOf(
                codeSourceUrl(KernelHound::class.java),
                codeSourceUrl(OptionalSbobCoreProbe::class.java),
                codeSourceUrl(MazewallProfiler::class.java),
                codeSourceUrl(ProcessLockdown::class.java),
                codeSourceUrl(LinuxNative::class.java),
                codeSourceUrl(Unit::class.java),
            ).distinct().toTypedArray()

        FilteredChildFirstClassLoader(urls).use { isolatedLoader ->
            val probe =
                isolatedLoader
                    .loadClass(OptionalSbobCoreProbe::class.java.name)
                    .getConstructor()
                    .newInstance() as Runnable
            probe.run()
            assertEquals("OK", probe.toString())
        }
    }

    private fun codeSourceUrl(cls: Class<*>): URL =
        checkNotNull(cls.protectionDomain?.codeSource?.location) {
            "Missing codeSource location for ${cls.name}"
        }

    private class FilteredChildFirstClassLoader(
        urls: Array<URL>,
    ) : URLClassLoader(urls, getPlatformClassLoader()) {
        override fun loadClass(
            name: String,
            resolve: Boolean,
        ): Class<*> {
            if (BLOCKED_PREFIXES.any(name::startsWith)) {
                throw ClassNotFoundException("Blocked optional dependency class: $name")
            }
            synchronized(getClassLoadingLock(name)) {
                val loaded = findLoadedClass(name)
                if (loaded != null) {
                    if (resolve) resolveClass(loaded)
                    return loaded
                }
                val fromSelf =
                    try {
                        findClass(name)
                    } catch (_: ClassNotFoundException) {
                        null
                    }
                val resolved = fromSelf ?: super.loadClass(name, false)
                if (resolve) resolveClass(resolved)
                return resolved
            }
        }
    }

    private companion object {
        val BLOCKED_PREFIXES: List<String> =
            listOf(
                "dev.mazewall.sbob.",
                "dev.mazewall.portal.",
                "kotlinx.coroutines.",
                "org.junit.platform.launcher.",
            )
    }
}

/**
 * Executed inside [OptionalSbobCoreClassloadingTest]'s isolated classloader without optional
 * `:sbob:*`, `:portals:*`, `kotlinx-coroutines-core`, or `junit-platform-launcher` classes.
 */
public class OptionalSbobCoreProbe : Runnable {
    private var outcome: String = "NOT_RUN"

    override fun run() {
        val loader = checkNotNull(javaClass.classLoader)
        assertBlocked(loader, "dev.mazewall.sbob.core.SinkSiteReconciler")
        assertBlocked(loader, "dev.mazewall.sbob.schema.JvmEffect")
        assertBlocked(loader, "dev.mazewall.portal.testing.PortalLoopbackHarness")
        assertBlocked(loader, "kotlinx.coroutines.CopyableThreadContextElement")
        assertBlocked(loader, "org.junit.platform.launcher.TestExecutionListener")

        val eagerClasses =
            listOf(
                KernelHound::class.java.name,
                ScopedProfiler::class.java.name,
                ProfilerAssertionError::class.java.name,
                MazewallAssertionError::class.java.name,
                BarrierTimeoutException::class.java.name,
                FaultNotTriggeredException::class.java.name,
                SbobAssertionError::class.java.name,
                IoBoundarySpec::class.java.name,
                NonBlockingSpec::class.java.name,
                SyscallBarrier::class.java.name,
                SyscallMatchers::class.java.name,
                SyscallFault::class.java.name,
                ContentionBudgetSpec::class.java.name,
                TestObservationRecorder::class.java.name,
                "dev.mazewall.kernelhound.internal.testing.TestInspectorPrewarmKt",
            )
        for (className in eagerClasses) {
            val initialized = Class.forName(className, true, loader)
            check(initialized.classLoader === loader) {
                "Expected $className to be loaded by isolated loader, got ${initialized.classLoader}"
            }
        }

        val ioSpec = IoBoundarySpec.builder().forbidExternalNetwork(true).build()
        check(ioSpec.forbidExternalNetwork) { "Expected forbidExternalNetwork=true" }
        val nbSpec = NonBlockingSpec.builder().build()
        check(nbSpec.scopeName.isNotBlank()) { "Expected non-blank NonBlockingSpec scopeName" }
        val connectMatcher = SyscallMatchers.connectToPort(PROBE_PORT)
        check(connectMatcher.toString().isNotEmpty()) { "Expected non-empty matcher description" }
        val fault = SyscallFault.create(SyscallMatchers.openFromStack("probe"), KernelFaultErrno.EIO)
        check(fault.errno == KernelFaultErrno.EIO.errno) { "Expected EIO fault errno" }
        val budget = ContentionBudgetSpec.builder().build()
        check(budget.workers >= 1) { "Expected positive default workers" }
        check(KernelHound.currentScopeId() == 0L) { "Expected zero scope id outside active scope" }
        TestObservationRecorder.prewarmSample()
        preloadPackageClasses()

        outcome = "OK"
    }

    override fun toString(): String = outcome

    private fun assertBlocked(
        loader: ClassLoader,
        className: String,
    ) {
        val loaded =
            try {
                Class.forName(className, false, loader)
                true
            } catch (_: ClassNotFoundException) {
                false
            }
        check(!loaded) { "Expected $className to be blocked by isolated classloader" }
    }

    private companion object {
        const val PROBE_PORT = 5432
    }
}
