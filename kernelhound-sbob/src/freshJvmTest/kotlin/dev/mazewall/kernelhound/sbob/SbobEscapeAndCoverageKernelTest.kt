@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.sbob

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.sbob.api.SbobEscapeAssertionError
import dev.mazewall.kernelhound.sbob.api.SbobKernelHound
import dev.mazewall.sbob.core.AttributionRoot
import dev.mazewall.sbob.core.AttributionRootKind
import dev.mazewall.sbob.core.SinkOriginKind
import dev.mazewall.sbob.core.SinkReachabilityWindow
import dev.mazewall.sbob.core.SinkSite
import dev.mazewall.sbob.core.SinkSiteManifest
import dev.mazewall.sbob.core.SinkSiteTier
import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.lang.foreign.Arena
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.ValueLayout
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration

@NeedsFreshJvm
class SbobEscapeAndCoverageKernelTest : BaseIntegrationTest() {
    @Test
    fun `captureAndReconcile passes modeled read, catches FFM escape, and enforces primary coverage`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "escapeAndCoverageBody")
    }

    fun escapeAndCoverageBody() {
        val dir = Files.createTempDirectory("mazewall-sbob-reconcile-")
        val sampleFile = dir.resolve("allowed.txt")
        val unmodeledFile = dir.resolve("escape.txt")
        Files.writeString(sampleFile, "ok")
        Files.writeString(unmodeledFile, "escaped")
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("kernel-sbob-reconcile")
                .diskPolicy(DiskPolicy.Unrestricted(allowFileBackedMmap = true))
                .orphanWindow(Duration.ZERO)
                .onUnsupportedPlatform(OnUnsupportedPlatform.FAIL_ALWAYS)
                .build()
        try {
            // 1. Modeled read reaches 100% coverage with zero escapes.
            val singleReadManifest = manifestWith(listOf(readSite()))
            val clean =
                SbobKernelHound.captureAndReconcile(
                    manifest = singleReadManifest,
                    spec = spec,
                    failOnOutOfModelEscape = true,
                    minPrimaryCoveragePercent = 100.0,
                ) {
                    readAllowedFile(sampleFile)
                }
            assertFalse(clean.skipped)
            assertEquals("ok", clean.value)
            assertTrue(clean.observations.isNotEmpty(), clean.profileDocumentJson)
            val cleanReport = requireNotNull(clean.reconciliationReport)
            assertTrue(cleanReport.outOfModelEscapes.isEmpty(), cleanReport.toText())
            assertEquals(100.0, cleanReport.primaryObservedCoveragePercent)

            // 2. Unmodeled FFM openat() downcall fails closed with pure-ASCII frozen stack summary.
            val emptyManifest = manifestWith(emptyList())
            val escapeErr =
                assertThrows<SbobEscapeAssertionError> {
                    SbobKernelHound.captureAndReconcile(
                        manifest = emptyManifest,
                        spec = spec,
                        failOnOutOfModelEscape = true,
                        minPrimaryCoveragePercent = 0.0,
                    ) {
                        invokeFfmOpenAtAndClose(unmodeledFile)
                    }
                }
            assertTrue(escapeErr.report.outOfModelEscapes.isNotEmpty(), escapeErr.message)
            val escapeMsg = requireNotNull(escapeErr.message)
            assertTrue(
                escapeMsg.all { it == '\n' || it == '\r' || it == '\t' || it.code in 0x20..0x7E },
                "Expected pure ASCII error message: $escapeMsg",
            )
            assertTrue(escapeMsg.contains("SbobEscapeAndCoverageKernelTest"), escapeMsg)
            assertTrue(escapeMsg.contains("openat"), escapeMsg)

            // 3. Partial exercise fails minPrimaryCoveragePercent with unexercised primary site ID.
            val twoSiteManifest = manifestWith(listOf(readSite(), unexercisedWriteSite()))
            val coverageErr =
                assertThrows<SbobEscapeAssertionError> {
                    SbobKernelHound.captureAndReconcile(
                        manifest = twoSiteManifest,
                        spec = spec,
                        failOnOutOfModelEscape = true,
                        minPrimaryCoveragePercent = 100.0,
                    ) {
                        readAllowedFile(sampleFile)
                    }
                }
            assertNotNull(coverageErr.report)
            assertEquals(50.0, coverageErr.report.primaryObservedCoveragePercent)
            val coverageMsg = requireNotNull(coverageErr.message)
            assertTrue(coverageMsg.contains("50.0"), coverageMsg)
            assertTrue(coverageMsg.contains("100.0"), coverageMsg)
            assertTrue(coverageMsg.contains("site-unexercised-write"), coverageMsg)
        } finally {
            KernelHound.shutdown()
            Files.deleteIfExists(unmodeledFile)
            Files.deleteIfExists(sampleFile)
            Files.deleteIfExists(dir)
        }
    }

    private fun readAllowedFile(path: Path): String = Files.readString(path)

    private fun invokeFfmOpenAtAndClose(path: Path): Int {
        val linker = Linker.nativeLinker()
        val lookup = linker.defaultLookup()
        val openatAddr = lookup.find("openat").orElseThrow()
        val closeAddr = lookup.find("close").orElseThrow()
        val openatHandle =
            linker.downcallHandle(
                openatAddr,
                FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT,
                ),
                Linker.Option.firstVariadicArg(3),
            )
        val closeHandle =
            linker.downcallHandle(
                closeAddr,
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
            )
        return Arena.ofConfined().use { arena ->
            val pathSeg = arena.allocateFrom(path.toString())
            val fd = openatHandle.invokeExact(AT_FDCWD, pathSeg, O_RDONLY, 0) as Int
            assertTrue(fd >= 0, "FFM openat failed: $fd")
            assertEquals(0, closeHandle.invokeExact(fd) as Int)
            fd
        }
    }

    private fun manifestWith(sites: List<SinkSite>): SinkSiteManifest =
        SinkSiteManifest(
            jarName = "testing-kernel.jar",
            profileName = "kernel",
            canonicalContentSha256 = DIGEST,
            sinkSites = sites,
            attributionRoots =
                listOf(
                    AttributionRoot(
                        id = "root-kernel",
                        method = "$CLASS_INTERNAL#escapeAndCoverageBody()V",
                        kind = AttributionRootKind.SBOB_SCOPE,
                        reachableSinkSiteIds = sites.map { it.id },
                    ),
                ),
        )

    private fun readSite(): SinkSite =
        SinkSite(
            id = "site-read-allowed",
            tier = SinkSiteTier.APPLICATION,
            callerMethod = "$CLASS_INTERNAL#readAllowedFile(Ljava/nio/file/Path;)Ljava/lang/String;",
            sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
            bytecodeIndex = 0,
            originKind = SinkOriginKind.JDK_CATALOG,
            originLabel = "Files.readString",
            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
            reachableFromRoots = listOf("root-kernel"),
        )

    private fun unexercisedWriteSite(): SinkSite =
        SinkSite(
            id = "site-unexercised-write",
            tier = SinkSiteTier.APPLICATION,
            callerMethod = "$CLASS_INTERNAL#neverCalledWrite(Ljava/nio/file/Path;)V",
            sinkCallee = "java/nio/file/Files#writeString(Ljava/nio/file/Path;Ljava/lang/CharSequence;)Ljava/nio/file/Path;",
            bytecodeIndex = 0,
            originKind = SinkOriginKind.JDK_CATALOG,
            originLabel = "Files.writeString",
            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
            effects = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            reachableFromRoots = listOf("root-kernel"),
        )

    private companion object {
        const val AT_FDCWD = -100
        const val O_RDONLY = 0
        const val CLASS_INTERNAL = "dev/mazewall/kernelhound/sbob/SbobEscapeAndCoverageKernelTest"
        val DIGEST = "b".repeat(64)
    }
}
