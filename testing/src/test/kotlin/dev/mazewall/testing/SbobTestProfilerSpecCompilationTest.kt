@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.testing

import dev.mazewall.sbob.core.ControlReadinessStatus
import dev.mazewall.sbob.core.ControlReadinessTier
import dev.mazewall.sbob.core.EnforcementControl
import dev.mazewall.sbob.core.XrayEnforcementReadiness
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.LibraryEntrypointEffects
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobLibraryManifest
import dev.mazewall.testing.api.IoBoundarySpec
import dev.mazewall.testing.api.OnUnsupportedPlatform
import dev.mazewall.testing.api.SbobTestProfiler
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import java.util.concurrent.Callable

class SbobTestProfilerSpecCompilationTest {
    private val digest = "0".repeat(64)

    @Test
    fun `empty allowedEffects forbids all observable effects and keeps io_uring disallowed`() {
        val spec = SbobTestProfiler.specFromAllowedEffects(emptySet())

        assertTrue(spec.forbidProcessExec)
        assertTrue(spec.forbidBindListen)
        assertTrue(spec.forbidAccept)
        assertTrue(spec.forbidExternalNetwork)
        assertTrue(spec.forbidDnsLookups)
        assertTrue(spec.forbidDatagramSockets)
        assertTrue(spec.forbidUnixDomainSockets)
        assertTrue(spec.forbidDiskIo)
        assertTrue(spec.ignoreClasspathJars)
        assertFalse(spec.forbidDiskWritesOnly)
        assertTrue(spec.forbidNativeLibraryLoads)
        assertFalse(spec.allowIoUring)
    }

    @Test
    fun `all JvmEffects allowed disables all mapped prohibitions and keeps io_uring disallowed`() {
        val spec = SbobTestProfiler.specFromAllowedEffects(JvmEffect.entries.toSet())

        assertFalse(spec.forbidProcessExec)
        assertFalse(spec.forbidBindListen)
        assertFalse(spec.forbidAccept)
        assertFalse(spec.forbidExternalNetwork)
        assertFalse(spec.forbidDnsLookups)
        assertFalse(spec.forbidDatagramSockets)
        assertFalse(spec.forbidUnixDomainSockets)
        assertFalse(spec.forbidDiskIo)
        assertFalse(spec.forbidDiskWritesOnly)
        assertFalse(spec.forbidNativeLibraryLoads)
        assertFalse(spec.allowIoUring)
    }

    @ParameterizedTest
    @EnumSource(JvmEffect::class)
    fun `every JvmEffect maps exhaustively when enabled versus omitted`(effect: JvmEffect) {
        val onlyEffect = SbobTestProfiler.specFromAllowedEffects(setOf(effect))
        val allExceptEffect = SbobTestProfiler.specFromAllowedEffects(JvmEffect.entries.toSet() - effect)

        when (effect) {
            JvmEffect.JVM_EFFECT_PROCESS_EXEC -> {
                assertFalse(onlyEffect.forbidProcessExec)
                assertTrue(allExceptEffect.forbidProcessExec)
            }

            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN -> {
                assertFalse(onlyEffect.forbidBindListen)
                assertTrue(allExceptEffect.forbidBindListen)
            }

            JvmEffect.JVM_EFFECT_NET_ACCEPT -> {
                assertFalse(onlyEffect.forbidAccept)
                assertTrue(allExceptEffect.forbidAccept)
            }

            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP -> {
                assertFalse(onlyEffect.forbidExternalNetwork)
                assertFalse(onlyEffect.forbidDnsLookups)
                assertTrue(onlyEffect.forbidDatagramSockets)
                assertTrue(allExceptEffect.forbidExternalNetwork)
                assertTrue(allExceptEffect.forbidDnsLookups)
                assertFalse(allExceptEffect.forbidDatagramSockets)
            }

            JvmEffect.JVM_EFFECT_NET_DATAGRAM -> {
                assertFalse(onlyEffect.forbidDatagramSockets)
                assertTrue(onlyEffect.forbidExternalNetwork)
                assertTrue(onlyEffect.forbidDnsLookups)
                assertTrue(allExceptEffect.forbidDatagramSockets)
                assertFalse(allExceptEffect.forbidExternalNetwork)
                assertFalse(allExceptEffect.forbidDnsLookups)
            }

            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET -> {
                assertFalse(onlyEffect.forbidUnixDomainSockets)
                assertTrue(allExceptEffect.forbidUnixDomainSockets)
            }

            JvmEffect.JVM_EFFECT_FS_READ -> {
                assertFalse(onlyEffect.forbidDiskIo)
                assertTrue(onlyEffect.forbidDiskWritesOnly)
                // Kernel asymmetry: omitting FS_READ while FS_WRITE_MUTATE is allowed must not forbid writes.
                assertFalse(allExceptEffect.forbidDiskIo)
                assertFalse(allExceptEffect.forbidDiskWritesOnly)
            }

            JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE -> {
                // Kernel asymmetry: FS_WRITE_MUTATE alone cannot forbid reads independently of writes.
                assertFalse(onlyEffect.forbidDiskIo)
                assertFalse(onlyEffect.forbidDiskWritesOnly)
                assertFalse(allExceptEffect.forbidDiskIo)
                assertTrue(allExceptEffect.forbidDiskWritesOnly)
            }

            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD -> {
                assertFalse(onlyEffect.forbidNativeLibraryLoads)
                assertTrue(allExceptEffect.forbidNativeLibraryLoads)
            }

            JvmEffect.JVM_EFFECT_FFI_DOWNCALL -> {
                assertEquals(
                    specFlags(SbobTestProfiler.specFromAllowedEffects(emptySet())),
                    specFlags(onlyEffect),
                )
                assertEquals(
                    specFlags(SbobTestProfiler.specFromAllowedEffects(JvmEffect.entries.toSet())),
                    specFlags(allExceptEffect),
                )
            }

            JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX -> {
                assertEquals(
                    specFlags(SbobTestProfiler.specFromAllowedEffects(emptySet())),
                    specFlags(onlyEffect),
                )
                assertEquals(
                    specFlags(SbobTestProfiler.specFromAllowedEffects(JvmEffect.entries.toSet())),
                    specFlags(allExceptEffect),
                )
            }

            JvmEffect.JVM_EFFECT_IO_URING -> {
                // Fail closed: io_uring stays disallowed unless explicitly opted in via configure.
                assertFalse(onlyEffect.allowIoUring)
                assertFalse(allExceptEffect.allowIoUring)
                val overridden =
                    SbobTestProfiler.specFromAllowedEffects(setOf(JvmEffect.JVM_EFFECT_IO_URING)) { builder ->
                        builder.allowIoUring(true)
                    }
                assertTrue(overridden.allowIoUring)
            }
        }
    }

    @Test
    fun `DNS lookups are forbidden whenever TCP connect is absent even if datagram is allowed`() {
        val noTcpNoDatagram = SbobTestProfiler.specFromAllowedEffects(setOf(JvmEffect.JVM_EFFECT_FS_READ))
        val tcpOnly = SbobTestProfiler.specFromAllowedEffects(setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP))
        val datagramOnly = SbobTestProfiler.specFromAllowedEffects(setOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM))
        val datagramWithDnsOverride =
            SbobTestProfiler.specFromAllowedEffects(setOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM)) { builder ->
                builder.forbidDnsLookups(false)
            }

        assertTrue(noTcpNoDatagram.forbidExternalNetwork)
        assertTrue(noTcpNoDatagram.forbidDatagramSockets)
        assertTrue(noTcpNoDatagram.forbidDnsLookups)

        assertFalse(tcpOnly.forbidExternalNetwork)
        assertTrue(tcpOnly.forbidDatagramSockets)
        assertFalse(tcpOnly.forbidDnsLookups)

        assertTrue(datagramOnly.forbidExternalNetwork)
        assertFalse(datagramOnly.forbidDatagramSockets)
        assertTrue(datagramOnly.forbidDnsLookups)

        assertTrue(datagramWithDnsOverride.forbidExternalNetwork)
        assertFalse(datagramWithDnsOverride.forbidDatagramSockets)
        assertFalse(datagramWithDnsOverride.forbidDnsLookups)
    }

    @Test
    fun `specFromLibraryManifest uses steadyState intersected with ceiling by default and full ceiling when false`() {
        val manifest =
            SbobLibraryManifest(
                module = "com.example:lib",
                version = "1.2.3",
                jarName = "lib-1.2.3.jar",
                canonicalContentSha256 = digest,
                ceilingEffects =
                    listOf(
                        JvmEffect.JVM_EFFECT_FS_READ,
                        JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                    ),
                steadyStateEffects =
                    listOf(
                        JvmEffect.JVM_EFFECT_FS_READ,
                        // Not in ceilingEffects; must be intersected away to match toCapabilitySummary().
                        JvmEffect.JVM_EFFECT_PROCESS_EXEC,
                    ),
            )

        val steadySpec = SbobTestProfiler.specFromLibraryManifest(manifest)
        assertEquals("sbob:com.example:lib", steadySpec.scopeName)
        assertFalse(steadySpec.forbidDiskIo)
        assertTrue(steadySpec.forbidDiskWritesOnly)
        assertTrue(steadySpec.forbidExternalNetwork)
        assertTrue(steadySpec.forbidProcessExec)

        val ceilingSpec = SbobTestProfiler.specFromLibraryManifest(manifest, steadyState = false)
        assertEquals("sbob:com.example:lib", ceilingSpec.scopeName)
        assertFalse(ceilingSpec.forbidDiskIo)
        assertTrue(ceilingSpec.forbidDiskWritesOnly)
        assertFalse(ceilingSpec.forbidExternalNetwork)
        assertTrue(ceilingSpec.forbidProcessExec)
    }

    @Test
    fun `specFromLibraryManifest matches entrypointMethod overriding steadyState and fails closed on blank unknown or duplicate`() {
        val manifest =
            SbobLibraryManifest(
                module = "com.example:parser",
                jarName = "parser.jar",
                canonicalContentSha256 = digest,
                ceilingEffects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC, JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                steadyStateEffects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                entrypointEffects =
                    listOf(
                        LibraryEntrypointEffects(
                            method = "com.example.Parser#parse(Ljava/lang/String;)V",
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                        ),
                    ),
            )

        // Default steadyState = true must still select the explicit entrypoint's effects.
        val entrySpecDefaultSteady =
            SbobTestProfiler.specFromLibraryManifest(
                manifest = manifest,
                entrypointMethod = "com.example.Parser#parse(Ljava/lang/String;)V",
            )
        assertEquals("sbob:com.example:parser#com.example.Parser#parse(Ljava/lang/String;)V", entrySpecDefaultSteady.scopeName)
        assertFalse(entrySpecDefaultSteady.forbidDiskIo)
        assertTrue(entrySpecDefaultSteady.forbidDiskWritesOnly)
        assertTrue(entrySpecDefaultSteady.forbidProcessExec)
        assertTrue(entrySpecDefaultSteady.forbidExternalNetwork)

        val entrySpecCeiling =
            SbobTestProfiler.specFromLibraryManifest(
                manifest = manifest,
                entrypointMethod = "com.example.Parser#parse(Ljava/lang/String;)V",
                steadyState = false,
            )
        assertEquals(specFlags(entrySpecDefaultSteady), specFlags(entrySpecCeiling))

        assertThrows(IllegalArgumentException::class.java) {
            SbobTestProfiler.specFromLibraryManifest(manifest, entrypointMethod = "")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SbobTestProfiler.specFromLibraryManifest(manifest, entrypointMethod = "   ")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SbobTestProfiler.assertLibraryManifest(
                manifest = manifest,
                entrypointMethod = "   ",
                block = Callable { "never-run" },
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            SbobTestProfiler.specFromLibraryManifest(manifest, entrypointMethod = "com.example.Parser#missing()V")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SbobTestProfiler.assertLibraryManifest(
                manifest = manifest,
                entrypointMethod = "com.example.Parser#missing()V",
                block = Callable { "never-run" },
            )
        }

        val duplicateManifest =
            manifest.copy(
                entrypointEffects =
                    listOf(
                        LibraryEntrypointEffects("com.example.Parser#dup()V", listOf(JvmEffect.JVM_EFFECT_FS_READ)),
                        LibraryEntrypointEffects("com.example.Parser#dup()V", listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP)),
                    ),
            )
        assertThrows(IllegalArgumentException::class.java) {
            SbobTestProfiler.specFromLibraryManifest(duplicateManifest, entrypointMethod = "com.example.Parser#dup()V")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SbobTestProfiler.assertLibraryManifest(
                manifest = duplicateManifest,
                entrypointMethod = "com.example.Parser#dup()V",
                block = Callable { "never-run" },
            )
        }
    }

    @Test
    fun `specFromLibraryManifest handles blank module name cleanly`() {
        val manifest =
            SbobLibraryManifest(
                module = "   ",
                jarName = "blank.jar",
                canonicalContentSha256 = digest,
            )

        val spec = SbobTestProfiler.specFromLibraryManifest(manifest)
        assertEquals("sbob-library-manifest", spec.scopeName)
    }

    @ParameterizedTest
    @EnumSource(ControlReadinessTier::class)
    fun `specFromXrayReadiness enforces controls at or below maxAllowedTier and leaves higher tiers open`(maxAllowedTier: ControlReadinessTier) {
        val orderedTiers = ControlReadinessTier.entries
        for (controlTier in orderedTiers) {
            val readiness = uniformReadiness(controlTier)
            val spec = SbobTestProfiler.specFromXrayReadiness(readiness, maxAllowedTier = maxAllowedTier)
            val expectedEnforced = controlTier.rank <= maxAllowedTier.rank

            assertEquals(expectedEnforced, spec.forbidProcessExec, "NO_EXEC for tier=$controlTier max=$maxAllowedTier")
            assertEquals(expectedEnforced, spec.forbidExternalNetwork, "NO_NETWORK external for tier=$controlTier max=$maxAllowedTier")
            assertEquals(expectedEnforced, spec.forbidDnsLookups, "NO_NETWORK dns for tier=$controlTier max=$maxAllowedTier")
            assertEquals(expectedEnforced, spec.forbidBindListen, "NO_NETWORK bind for tier=$controlTier max=$maxAllowedTier")
            assertEquals(expectedEnforced, spec.forbidAccept, "NO_NETWORK accept for tier=$controlTier max=$maxAllowedTier")
            assertEquals(expectedEnforced, spec.forbidDatagramSockets, "NO_NETWORK dgram for tier=$controlTier max=$maxAllowedTier")
            assertEquals(expectedEnforced, spec.forbidUnixDomainSockets, "NO_NETWORK unix for tier=$controlTier max=$maxAllowedTier")
            assertEquals(expectedEnforced, spec.forbidDiskWritesOnly, "READ_ONLY_FS for tier=$controlTier max=$maxAllowedTier")
            assertEquals(expectedEnforced, spec.forbidNativeLibraryLoads, "NO_NATIVE_FFI for tier=$controlTier max=$maxAllowedTier")
            assertFalse(spec.forbidDiskIo)
            assertFalse(spec.allowIoUring)
        }
    }

    @Test
    fun `specFromXrayReadiness defaults maxAllowedTier to OPAQUE_NATIVE_UNVERIFIED and evaluates each control independently`() {
        val readiness =
            XrayEnforcementReadiness(
                controls =
                    listOf(
                        ControlReadinessStatus(EnforcementControl.NO_EXEC, ControlReadinessTier.STATICALLY_CLEAN, rationale = "clean"),
                        ControlReadinessStatus(EnforcementControl.NO_NETWORK, ControlReadinessTier.LIBRARY_ONLY_BLOCKED, rationale = "lib"),
                        ControlReadinessStatus(EnforcementControl.READ_ONLY_FS, ControlReadinessTier.OPAQUE_NATIVE_UNVERIFIED, rationale = "opaque"),
                        ControlReadinessStatus(EnforcementControl.NO_NATIVE_FFI, ControlReadinessTier.CANDIDATE_WITH_STATIC_CAVEATS, rationale = "caveat"),
                    ),
            )

        val spec = SbobTestProfiler.specFromXrayReadiness(readiness)
        assertEquals("xray-readiness", spec.scopeName)
        assertTrue(spec.forbidProcessExec)
        assertFalse(spec.forbidExternalNetwork)
        assertFalse(spec.forbidDnsLookups)
        assertFalse(spec.forbidBindListen)
        assertFalse(spec.forbidAccept)
        assertFalse(spec.forbidDatagramSockets)
        assertFalse(spec.forbidUnixDomainSockets)
        assertTrue(spec.forbidDiskWritesOnly)
        assertTrue(spec.forbidNativeLibraryLoads)
        assertFalse(spec.allowIoUring)
    }

    @Test
    fun `specFromXrayReadiness fails closed when a control status is missing`() {
        val incomplete =
            XrayEnforcementReadiness(
                controls =
                    listOf(
                        ControlReadinessStatus(EnforcementControl.NO_EXEC, ControlReadinessTier.STATICALLY_CLEAN, rationale = "clean"),
                    ),
            )

        assertThrows(SbobFailureException::class.java) {
            SbobTestProfiler.specFromXrayReadiness(incomplete)
        }
    }

    @Test
    fun `configure callback runs after derived defaults across all factory methods`() {
        val allowedSpec =
            SbobTestProfiler.specFromAllowedEffects(emptySet()) { builder ->
                builder
                    .scopeName("custom-allowed")
                    .dbPorts(5432)
                    .allowReadOnlyPathPrefixes("/opt/config")
                    .forbidProcessExec(false)
                    .onUnsupportedPlatform(OnUnsupportedPlatform.FAIL_ALWAYS)
            }
        assertEquals("custom-allowed", allowedSpec.scopeName)
        assertEquals(setOf(5432), allowedSpec.dbPorts)
        assertEquals(setOf("/opt/config"), allowedSpec.allowedReadOnlyPathPrefixes)
        assertFalse(allowedSpec.forbidProcessExec)
        assertEquals(OnUnsupportedPlatform.FAIL_ALWAYS, allowedSpec.onUnsupportedPlatform)

        val manifest =
            SbobLibraryManifest(
                module = "com.example:svc",
                jarName = "svc.jar",
                canonicalContentSha256 = digest,
            )
        val manifestSpec =
            SbobTestProfiler.specFromLibraryManifest(manifest) { builder ->
                builder
                    .scopeName("custom-manifest")
                    .dbPorts(5433)
                    .allowIoUring(true)
            }
        assertEquals("custom-manifest", manifestSpec.scopeName)
        assertEquals(setOf(5433), manifestSpec.dbPorts)
        assertTrue(manifestSpec.allowIoUring)

        val readinessSpec =
            SbobTestProfiler.specFromXrayReadiness(uniformReadiness(ControlReadinessTier.STATICALLY_CLEAN)) { builder ->
                builder
                    .scopeName("custom-xray")
                    .forbidBindListen(false)
                    .allowIoUring(true)
                    .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
            }
        assertEquals("custom-xray", readinessSpec.scopeName)
        assertFalse(readinessSpec.forbidBindListen)
        assertTrue(readinessSpec.allowIoUring)
        assertEquals(OnUnsupportedPlatform.SKIP_ALWAYS, readinessSpec.onUnsupportedPlatform)
    }

    private fun uniformReadiness(tier: ControlReadinessTier): XrayEnforcementReadiness =
        XrayEnforcementReadiness(
            controls = EnforcementControl.entries.map { control -> ControlReadinessStatus(control, tier, rationale = "test") },
        )

    private fun specFlags(spec: IoBoundarySpec): List<Boolean> =
        listOf(
            spec.forbidProcessExec,
            spec.forbidBindListen,
            spec.forbidAccept,
            spec.forbidExternalNetwork,
            spec.forbidDnsLookups,
            spec.forbidDatagramSockets,
            spec.forbidUnixDomainSockets,
            spec.forbidDiskIo,
            spec.forbidDiskWritesOnly,
            spec.forbidNativeLibraryLoads,
            spec.allowIoUring,
        )
}
