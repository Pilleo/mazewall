@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.sbob

import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.sbob.api.SbobKernelHound
import dev.mazewall.sbob.core.ControlReadinessStatus
import dev.mazewall.sbob.core.ControlReadinessTier
import dev.mazewall.sbob.core.EnforcementControl
import dev.mazewall.sbob.core.SinkSiteManifest
import dev.mazewall.sbob.core.XrayEnforcementReadiness
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.LibraryEntrypointEffects
import dev.mazewall.sbob.schema.SbobLibraryManifest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource

class SbobKernelHoundSpecTest {
    private val digest = "0".repeat(64)

    @Test
    fun `empty allowedEffects forbids all observable effects and keeps io_uring disallowed`() {
        val spec = SbobKernelHound.specFromAllowedEffects(emptySet())

        assertEquals(DescendantPolicy.ForbidExec, spec.descendantPolicy)
        assertEquals(NetworkPolicy.denyAll(), spec.networkPolicy)
        val disk = spec.diskPolicy as DiskPolicy.Forbidden
        assertTrue(disk.ignoreClasspathJars)
        assertTrue(spec.forbidNativeLibraryLoads)
        assertFalse(spec.allowIoUring)
    }

    @Test
    fun `all JvmEffects allowed disables all mapped prohibitions and keeps io_uring disallowed`() {
        val spec = SbobKernelHound.specFromAllowedEffects(JvmEffect.entries.toSet())

        assertEquals(DescendantPolicy.Ignore, spec.descendantPolicy)
        assertTrue(spec.networkPolicy is NetworkPolicy.Unrestricted)
        assertTrue(spec.diskPolicy is DiskPolicy.Unrestricted)
        assertFalse(spec.forbidNativeLibraryLoads)
        assertFalse(spec.allowIoUring)
    }

    @ParameterizedTest
    @EnumSource(JvmEffect::class)
    fun `every JvmEffect maps exhaustively when enabled versus omitted`(effect: JvmEffect) {
        val onlyEffect = SbobKernelHound.specFromAllowedEffects(setOf(effect))
        val allExceptEffect = SbobKernelHound.specFromAllowedEffects(JvmEffect.entries.toSet() - effect)

        when (effect) {
            JvmEffect.JVM_EFFECT_PROCESS_EXEC -> {
                assertEquals(DescendantPolicy.Ignore, onlyEffect.descendantPolicy)
                assertEquals(DescendantPolicy.ForbidExec, allExceptEffect.descendantPolicy)
            }
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN -> {
                assertFalse((onlyEffect.networkPolicy as NetworkPolicy.Restricted).forbidBindListen)
                assertTrue((allExceptEffect.networkPolicy as NetworkPolicy.Restricted).forbidBindListen)
            }
            JvmEffect.JVM_EFFECT_NET_ACCEPT -> {
                assertFalse((onlyEffect.networkPolicy as NetworkPolicy.Restricted).forbidAccept)
                assertTrue((allExceptEffect.networkPolicy as NetworkPolicy.Restricted).forbidAccept)
            }
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP -> {
                assertFalse((onlyEffect.networkPolicy as NetworkPolicy.Restricted).forbidExternalTcp)
                assertTrue((allExceptEffect.networkPolicy as NetworkPolicy.Restricted).forbidExternalTcp)
                assertTrue((allExceptEffect.networkPolicy as NetworkPolicy.Restricted).forbidDns)
            }
            JvmEffect.JVM_EFFECT_NET_DATAGRAM -> {
                assertFalse((onlyEffect.networkPolicy as NetworkPolicy.Restricted).forbidDatagrams)
                assertTrue((allExceptEffect.networkPolicy as NetworkPolicy.Restricted).forbidDatagrams)
            }
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET -> {
                assertFalse((onlyEffect.networkPolicy as NetworkPolicy.Restricted).forbidUnixSockets)
                assertTrue((allExceptEffect.networkPolicy as NetworkPolicy.Restricted).forbidUnixSockets)
            }
            JvmEffect.JVM_EFFECT_FS_READ -> {
                assertTrue(onlyEffect.diskPolicy is DiskPolicy.ReadOnly)
                assertTrue(allExceptEffect.diskPolicy is DiskPolicy.Unrestricted)
            }
            JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE -> {
                assertTrue(onlyEffect.diskPolicy is DiskPolicy.Unrestricted)
                assertTrue(allExceptEffect.diskPolicy is DiskPolicy.ReadOnly)
            }
            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD -> {
                assertFalse(onlyEffect.forbidNativeLibraryLoads)
                assertTrue(allExceptEffect.forbidNativeLibraryLoads)
            }
            JvmEffect.JVM_EFFECT_IO_URING -> {
                assertFalse(onlyEffect.allowIoUring)
                assertFalse(allExceptEffect.allowIoUring)
            }
            JvmEffect.JVM_EFFECT_FFI_DOWNCALL,
            JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX,
            -> {
                assertFalse(onlyEffect.allowIoUring)
                assertFalse(allExceptEffect.allowIoUring)
            }
        }
    }

    @Test
    fun `specFromLibraryManifest selects steadyState, ceiling, or entrypoint and rejects invalid entrypointMethod`() {
        val manifest =
            SbobLibraryManifest(
                module = "sample-lib",
                jarName = "sample-lib.jar",
                canonicalContentSha256 = digest,
                ceilingEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                steadyStateEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                entrypointEffects =
                    listOf(
                        LibraryEntrypointEffects(
                            method = "com.example.Parser#parse()V",
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                        ),
                    ),
            )

        assertTrue(SbobKernelHound.specFromLibraryManifest(manifest, steadyState = true).diskPolicy is DiskPolicy.ReadOnly)
        assertTrue(SbobKernelHound.specFromLibraryManifest(manifest, steadyState = false).diskPolicy is DiskPolicy.Unrestricted)
        assertTrue(SbobKernelHound.specFromLibraryManifest(manifest, entrypointMethod = "com.example.Parser#parse()V").diskPolicy is DiskPolicy.ReadOnly)
        assertThrows(IllegalArgumentException::class.java) {
            SbobKernelHound.specFromLibraryManifest(manifest, entrypointMethod = " ")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SbobKernelHound.specFromLibraryManifest(manifest, entrypointMethod = "missing")
        }
    }

    @Test
    fun `specFromXrayReadiness maps controls by tier threshold`() {
        val readiness =
            XrayEnforcementReadiness(
                controls =
                    EnforcementControl.entries.map { control ->
                        ControlReadinessStatus(
                            control = control,
                            tier = ControlReadinessTier.STATICALLY_CLEAN,
                            rationale = "clean",
                        )
                    },
            )
        val spec = SbobKernelHound.specFromXrayReadiness(readiness)
        assertEquals(DescendantPolicy.ForbidExec, spec.descendantPolicy)
        assertEquals(NetworkPolicy.denyAll(), spec.networkPolicy)
        assertTrue(spec.diskPolicy is DiskPolicy.ReadOnly)
        assertTrue(spec.forbidNativeLibraryLoads)
        assertFalse(spec.allowIoUring)
    }

    @Test
    fun `captureAndReconcile rejects out-of-range and NaN minPrimaryCoveragePercent`() {
        val manifest =
            SinkSiteManifest(
                jarName = "sample.jar",
                profileName = "sample",
                canonicalContentSha256 = digest,
                sinkSites = emptyList(),
                attributionRoots = emptyList(),
            )
        for (invalid in listOf(-0.1, 100.1, Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY)) {
            assertThrows(IllegalArgumentException::class.java) {
                SbobKernelHound.captureAndReconcile(
                    manifest = manifest,
                    minPrimaryCoveragePercent = invalid,
                ) { "ignored" }
            }
        }
    }
}
