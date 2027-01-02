@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.sbob

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.sbob.core.AttributionRoot
import dev.mazewall.sbob.core.AttributionRootKind
import dev.mazewall.sbob.core.DependencyXrayScanner
import dev.mazewall.sbob.core.EnforcementControl
import dev.mazewall.sbob.core.ReconciledObservation
import dev.mazewall.sbob.core.RuntimeObservation
import dev.mazewall.sbob.core.RuntimeStackFrame
import dev.mazewall.sbob.core.SinkOriginKind
import dev.mazewall.sbob.core.SinkReachabilityWindow
import dev.mazewall.sbob.core.SinkSite
import dev.mazewall.sbob.core.SinkSiteManifest
import dev.mazewall.sbob.core.SinkSiteReconciler
import dev.mazewall.sbob.core.SinkSiteTier
import dev.mazewall.sbob.core.XrayOutputFormat
import dev.mazewall.sbob.core.XrayReportAggregator
import dev.mazewall.sbob.core.XrayReportDiffer
import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

// @ref: docs/architecture/proposal-testing-profiler.md

@NeedsFreshJvm
@EnabledIfLinuxAndSupported
class SbobSelfDogfoodKernelTest : BaseIntegrationTest() {
    @Test
    fun `audit 1 - sbob Dependency X-Ray scanner, differ, aggregator, and renderers run strictly offline and read-only`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "auditSbobXrayOfflineReadOnlyBody")
    }

    fun auditSbobXrayOfflineReadOnlyBody() {
        val fixtureDir = Files.createTempDirectory("mazewall-dogfood-xray-").toRealPath()
        try {
            val baselineDir = Files.createDirectory(fixtureDir.resolve("baseline"))
            val candidateDir = Files.createDirectory(fixtureDir.resolve("candidate"))
            val baselineJar = baselineDir.resolve("sample-lib-1.0.0.jar")
            val candidateJar = candidateDir.resolve("sample-lib-2.0.0.jar")
            writeSyntheticJar(baselineJar, "1.0.0", buildBenignClass("com/dogfood/Sample"))
            writeSyntheticJar(candidateJar, "2.0.0", buildExecClass("com/dogfood/Sample"))
            val prewarmReport = DependencyXrayScanner.scanJar(baselineJar)
            assertEquals(1, prewarmReport.artifacts.size)
            assertTrue(prewarmReport.render(XrayOutputFormat.HTML).isNotBlank())
            val spec = buildXrayOfflineSpec(fixtureDir)
            val rendered =
                KernelHound.assertIoBoundaryValue(spec) {
                    val base = DependencyXrayScanner.scanDirectory(baselineDir)
                    val cand = DependencyXrayScanner.scanFiles(listOf(candidateJar), "candidate-dogfood")
                    val diff = XrayReportDiffer.diff(base, cand)
                    val agg = XrayReportAggregator.aggregate(listOf(base, cand), "dogfood-aggregate")
                    val readiness = agg.enforcementReadiness()
                    assertEquals(1, base.artifacts.size)
                    assertEquals(1, cand.artifacts.size)
                    assertTrue(diff.artifactDiffs.any { it.isEscalated }, "Expected escalated diff for ProcessBuilder.start()")
                    assertTrue(agg.artifacts.isNotEmpty())
                    assertEquals(EnforcementControl.entries.size, readiness.controls.size)
                    val reconcile = SinkSiteReconciler.reconcile(buildDogfoodManifest(), buildDogfoodObservations())
                    assertEquals(1, reconcile.primaryObservedCount)
                    assertEquals(
                        ReconciledObservation.ScopedWitness::class.java.simpleName,
                        reconcile.observations
                        .singleOrNull()
                        ?.javaClass
                        ?.simpleName,
                    )
                    XrayOutputFormat.entries.associateWith(agg::render)
                } ?: error("Expected live Linux seccomp_unotify support for Audit 1")
            XrayOutputFormat.entries.forEach { format ->
                assertTrue(rendered[format].orEmpty().isNotBlank(), "Expected non-blank render output for $format")
            }
        } finally {
            KernelHound.shutdown()
            fixtureDir.toFile().deleteRecursively()
        }
    }

    private fun buildXrayOfflineSpec(fixtureDir: Path): IoBoundarySpec {
        val javaHome = Path.of(System.getProperty("java.home"))
        val readOnlyPrefixes = setOf(fixtureDir.toString(), javaHome.toAbsolutePath().normalize().toString(), javaHome.toRealPath().toString())
        return IoBoundarySpec
            .builder()
            .scopeName("dogfood-sbob-xray-offline")
            .networkPolicy(NetworkPolicy.denyAll())
            .descendantPolicy(DescendantPolicy.ForbidExec)
            .forbidNativeLibraryLoads(true)
            .diskPolicy(
                DiskPolicy.Forbidden(
                    allowedReadOnlyPathPrefixes = readOnlyPrefixes,
                    ignoreClasspathJars = true,
                    allowFileBackedMmap = false,
                ),
            ).allowIoUring(false)
            .forbidFdLeaks(true)
            .orphanWindow(Duration.ZERO)
            .build()
    }

    private fun buildDogfoodManifest(): SinkSiteManifest {
        val site =
            SinkSite(
                id = "app-site-1",
                tier = SinkSiteTier.APPLICATION,
                callerMethod = "com/dogfood/Service#load()V",
                sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                bytecodeIndex = 4,
                lineNumber = 12,
                originKind = SinkOriginKind.JDK_CATALOG,
                originLabel = "Files.readString",
                phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                reachableFromRoots = listOf("root-1"),
            )
        val root = AttributionRoot("root-1", "com/dogfood/Service#handle()V", AttributionRootKind.SBOB_SCOPE, listOf("app-site-1"))
        return SinkSiteManifest(jarName = "dogfood.jar", profileName = "dogfood-profile", canonicalContentSha256 = "0".repeat(64), sinkSites = listOf(site), attributionRoots = listOf(root))
    }

    private fun buildDogfoodObservations(): List<RuntimeObservation> {
        val stack =
            listOf(
                RuntimeStackFrame("java.nio.file.Files", "readString", "Files.java", 3200),
                RuntimeStackFrame("com.dogfood.Service", "load", "Service.java", 12),
                RuntimeStackFrame("com.dogfood.Service", "handle", "Service.java", 7),
            )
        return listOf(RuntimeObservation("openat", setOf(JvmEffect.JVM_EFFECT_FS_READ), listOf("/var/data/input.txt"), stack))
    }

    private fun writeSyntheticJar(
        target: Path,
        version: String,
        classBytes: ByteArray,
    ) {
        val pom = "groupId=com.dogfood\nartifactId=sample-lib\nversion=$version\n".toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(target)).use { jar ->
            jar.putNextEntry(JarEntry("META-INF/maven/com.dogfood/sample-lib/pom.properties"))
            jar.write(pom)
            jar.closeEntry()
            jar.putNextEntry(JarEntry("com/dogfood/Sample.class"))
            jar.write(classBytes)
            jar.closeEntry()
        }
    }

    private fun buildBenignClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("ping", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { it.return_() }
        }

    private fun buildExecClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("run", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                val pb = ClassDesc.ofInternalName("java/lang/ProcessBuilder")
                code
                    .new_(pb)
                    .dup()
                    .iconst_0()
                    .anewarray(ConstantDescs.CD_String)
                code.invokespecial(pb, "<init>", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"))
                code.invokevirtual(pb, "start", MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"))
                code.pop()
                code.return_()
            }
        }
}
