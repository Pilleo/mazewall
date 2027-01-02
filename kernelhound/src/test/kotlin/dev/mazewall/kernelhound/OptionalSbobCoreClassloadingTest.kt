@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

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
import dev.mazewall.kernelhound.api.PortalKernelHound
import dev.mazewall.kernelhound.api.ProfilerAssertionError
import dev.mazewall.kernelhound.api.SbobAssertionError
import dev.mazewall.kernelhound.api.SbobKernelHound
import dev.mazewall.kernelhound.api.ScopedProfiler
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatchers
import dev.mazewall.kernelhound.internal.sbob.TestObservationRecorder
import dev.mazewall.kernelhound.internal.testing.preloadPackageClasses
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.portal.Capability
import dev.mazewall.portal.testing.PortalLoopbackHarness
import dev.mazewall.sbob.core.SinkSiteReconciler
import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.net.URL
import java.net.URLClassLoader
import java.util.concurrent.TimeUnit

class OptionalSbobCoreClassloadingTest {
    @Test
    fun `core KernelHound and ScopedProfiler load and prewarm without optional sbob portal coroutines or junit launcher`() {
        val urls =
            listOf(
                codeSourceUrl(KernelHound::class.java),
                codeSourceUrl(OptionalSbobCoreProbe::class.java),
                codeSourceUrl(ProcessLockdown::class.java),
                codeSourceUrl(LinuxNative::class.java),
                codeSourceUrl(Unit::class.java),
            ).distinct().toTypedArray()

        runProbeInIsolatedLoader(urls, CORE_ONLY_BLOCKED_PREFIXES, OptionalSbobCoreProbe::class.java.name)
    }

    @Test
    fun `sbob-only isolation mode loads SbobKernelHound without portal coroutines or junit launcher`() {
        val urls =
            listOf(
                codeSourceUrl(KernelHound::class.java),
                codeSourceUrl(OptionalSbobOnlyProbe::class.java),
                codeSourceUrl(ProcessLockdown::class.java),
                codeSourceUrl(LinuxNative::class.java),
                codeSourceUrl(SinkSiteReconciler::class.java),
                codeSourceUrl(JvmEffect::class.java),
                codeSourceUrl(kotlinx.serialization.KSerializer::class.java),
                codeSourceUrl(kotlinx.serialization.json.Json::class.java),
                codeSourceUrl(Unit::class.java),
            ).distinct().toTypedArray()

        runProbeInIsolatedLoader(urls, SBOB_ONLY_BLOCKED_PREFIXES, OptionalSbobOnlyProbe::class.java.name)
    }

    @Test
    fun `portal-only isolation mode loads PortalKernelHound without sbob coroutines or junit launcher`() {
        val urls =
            listOf(
                codeSourceUrl(KernelHound::class.java),
                codeSourceUrl(OptionalPortalOnlyProbe::class.java),
                codeSourceUrl(ProcessLockdown::class.java),
                codeSourceUrl(LinuxNative::class.java),
                codeSourceUrl(Capability::class.java),
                codeSourceUrl(PortalLoopbackHarness::class.java),
                codeSourceUrl(Unit::class.java),
            ).distinct().toTypedArray()

        runProbeInIsolatedLoader(urls, PORTAL_ONLY_BLOCKED_PREFIXES, OptionalPortalOnlyProbe::class.java.name)
    }

    @Test
    fun `limit-modules without jdk jfr loads core KernelHound and probes ScopedProfiler cleanly`() {
        val javaBin =
            ProcessHandle
                .current()
                .info()
                .command()
                .orElse(File(System.getProperty("java.home"), "bin/java").absolutePath)
        val cp =
            listOf(
                codeSourceUrl(KernelHound::class.java),
                codeSourceUrl(NoJfrSubprocessMain::class.java),
                codeSourceUrl(ProcessLockdown::class.java),
                codeSourceUrl(LinuxNative::class.java),
                codeSourceUrl(Unit::class.java),
            ).distinct().joinToString(File.pathSeparator) { File(it.toURI()).absolutePath }

        val process =
            ProcessBuilder(
                javaBin,
                "--enable-native-access=ALL-UNNAMED",
                "--limit-modules",
                "java.base,java.logging,java.management",
                "-cp",
                cp,
                NoJfrSubprocessMain::class.java.name,
            ).redirectErrorStream(true)
                .start()
        val output = process.inputStream.bufferedReader().readText()
        assertTrue(process.waitFor(30, TimeUnit.SECONDS), "Subprocess timed out: $output")
        assertEquals(0, process.exitValue(), "Expected exit 0 without jdk.jfr, got ${process.exitValue()}: $output")
        assertTrue(output.contains("NO_JFR_OK"), "Unexpected subprocess output: $output")
    }

    private fun runProbeInIsolatedLoader(
        urls: Array<URL>,
        blockedPrefixes: List<String>,
        probeClassName: String,
    ) {
        FilteredChildFirstClassLoader(urls, blockedPrefixes).use { isolatedLoader ->
            val probe =
                isolatedLoader
                    .loadClass(probeClassName)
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
        private val blockedPrefixes: List<String>,
    ) : URLClassLoader(urls, getPlatformClassLoader()) {
        override fun loadClass(
            name: String,
            resolve: Boolean,
        ): Class<*> {
            if (blockedPrefixes.any(name::startsWith)) {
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
        val CORE_ONLY_BLOCKED_PREFIXES: List<String> =
            listOf(
                "dev.mazewall.sbob.",
                "dev.mazewall.portal.",
                "kotlinx.coroutines.",
                "org.junit.platform.launcher.",
            )
        val SBOB_ONLY_BLOCKED_PREFIXES: List<String> =
            listOf(
                "dev.mazewall.portal.",
                "kotlinx.coroutines.",
                "org.junit.platform.launcher.",
            )
        val PORTAL_ONLY_BLOCKED_PREFIXES: List<String> =
            listOf(
                "dev.mazewall.sbob.",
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
        val fault =
            SyscallFault
                .builder()
                .matcher(SyscallMatchers.openFromStack("probe"))
                .errno(KernelFaultErrno.EIO)
                .build()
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

/**
 * Executed inside [OptionalSbobCoreClassloadingTest]'s `sbob`-only isolated classloader without
 * `:portals:*`, `kotlinx-coroutines-core`, or `junit-platform-launcher` classes.
 */
public class OptionalSbobOnlyProbe : Runnable {
    private var outcome: String = "NOT_RUN"

    override fun run() {
        val loader = checkNotNull(javaClass.classLoader)
        assertBlocked(loader, "dev.mazewall.portal.testing.PortalLoopbackHarness")
        assertBlocked(loader, "kotlinx.coroutines.CopyableThreadContextElement")
        assertBlocked(loader, "org.junit.platform.launcher.TestExecutionListener")

        val spec = SbobKernelHound.specFromAllowedEffects(emptySet())
        check(spec.forbidExternalNetwork) { "Expected SbobKernelHound empty effects to forbid external network" }
        check(spec.forbidProcessExec) { "Expected SbobKernelHound empty effects to forbid process exec" }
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
        check(!loaded) { "Expected $className to be blocked by sbob-only classloader" }
    }
}

/**
 * Executed inside [OptionalSbobCoreClassloadingTest]'s `portal`-only isolated classloader without
 * `:sbob:*`, `kotlinx-coroutines-core`, or `junit-platform-launcher` classes.
 */
public class OptionalPortalOnlyProbe : Runnable {
    private var outcome: String = "NOT_RUN"

    override fun run() {
        val loader = checkNotNull(javaClass.classLoader)
        assertBlocked(loader, "dev.mazewall.sbob.core.SinkSiteReconciler")
        assertBlocked(loader, "dev.mazewall.sbob.schema.JvmEffect")
        assertBlocked(loader, "kotlinx.coroutines.CopyableThreadContextElement")
        assertBlocked(loader, "org.junit.platform.launcher.TestExecutionListener")

        val spec = PortalKernelHound.workerBoundarySpec()
        check(spec.forbidExternalNetwork) { "Expected PortalKernelHound worker spec to forbid external network" }
        check(spec.forbidProcessExec) { "Expected PortalKernelHound worker spec to forbid process exec" }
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
        check(!loaded) { "Expected $className to be blocked by portal-only classloader" }
    }
}

/**
 * Subprocess entrypoint run under `--limit-modules java.base,java.logging,java.management` (no `jdk.jfr`).
 */
public object NoJfrSubprocessMain {
    @JvmStatic
    public fun main(args: Array<String>) {
        val jfrLoaded =
            try {
                Class.forName("jdk.jfr.Recording")
                true
            } catch (_: ClassNotFoundException) {
                false
            }
        check(!jfrLoaded) { "Expected jdk.jfr.Recording to be unavailable under --limit-modules" }
        val spec = IoBoundarySpec.builder().forbidExternalNetwork(true).build()
        check(spec.forbidExternalNetwork) { "Expected forbidExternalNetwork=true" }
        check(KernelHound.currentScopeId() == 0L) { "Expected zero scope id outside active scope" }
        ScopedProfiler.isSupported()
        println("NO_JFR_OK")
    }
}
