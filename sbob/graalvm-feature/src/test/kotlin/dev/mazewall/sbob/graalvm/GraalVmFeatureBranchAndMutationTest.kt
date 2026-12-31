package dev.mazewall.sbob.graalvm

import com.oracle.graal.pointsto.infrastructure.ResolvedSignature
import com.oracle.graal.pointsto.meta.AnalysisMethod
import com.oracle.graal.pointsto.meta.AnalysisType
import com.oracle.graal.pointsto.meta.AnalysisUniverse
import dev.mazewall.sbob.core.ExplodedAotUniverse
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.schema.EscapeKind
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobWaivers
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.nio.file.Files
import java.nio.file.Path
import java.time.LocalDate

class GraalVmFeatureBranchAndMutationTest {
    private fun writeEmptyClass(
        classesDir: Path,
        internalName: String,
    ) {
        val bytes =
            ClassFile.of().build(
                java.lang.constant.ClassDesc
                .ofInternalName(internalName),
            ) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC)
            }
        val target = classesDir.resolve("$internalName.class")
        Files.createDirectories(target.parent)
        Files.write(target, bytes)
    }

    @Test
    fun `PointsToGraphSnapshot exposes all properties steadyStateEffects fallback and witnessPath`() {
        val root = MethodSignature("com/acme/App", "main", "([Ljava/lang/String;)V")
        val child = MethodSignature("com/acme/Svc", "handle", "()V")
        val leaf = MethodSignature("com/acme/Io", "readFile", "()V")
        val edges = mapOf(root to setOf(child), child to setOf(leaf))
        val effects =
            mapOf(
                root to setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                leaf to setOf(JvmEffect.JVM_EFFECT_FS_READ),
            )
        val parents = mapOf(root to null, child to root, leaf to child)
        val proxies = setOf(listOf("com/acme/Api"))

        val withPhaseB =
            PointsToGraphSnapshot(
                reachableClasses = setOf("com/acme/App", "com/acme/Svc"),
                phaseAMethods = setOf(root, child, leaf),
                phaseBMethods = setOf(child, leaf),
                callEdges = edges,
                instantiatedTypes = setOf("com/acme/Svc"),
                dynamicProxyTuples = proxies,
                lambdaHostClasses = setOf("com/acme/App"),
                phase0PreInitClasses = setOf("io/netty/util/NetUtil"),
                methodEffectsMap = effects,
                witnessParents = parents,
            )

        assertEquals(setOf("com/acme/App", "com/acme/Svc"), withPhaseB.reachableClasses)
        assertEquals(setOf(root, child, leaf), withPhaseB.phaseAMethods)
        assertEquals(setOf(child, leaf), withPhaseB.phaseBMethods)
        assertEquals(edges, withPhaseB.callEdges)
        assertEquals(setOf("com/acme/Svc"), withPhaseB.instantiatedTypes)
        assertEquals(proxies, withPhaseB.dynamicProxyTuples)
        assertEquals(setOf("com/acme/App"), withPhaseB.lambdaHostClasses)
        assertEquals(setOf("io/netty/util/NetUtil"), withPhaseB.phase0PreInitClasses)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ), withPhaseB.methodEffects(leaf))
        assertTrue(withPhaseB.methodEffects(child).isEmpty())
        assertEquals(setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC, JvmEffect.JVM_EFFECT_FS_READ), withPhaseB.processEffects)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ), withPhaseB.steadyStateEffects)
        assertEquals(listOf(root.toString(), child.toString(), leaf.toString()), withPhaseB.witnessPath(leaf))
        assertEquals(listOf(root.toString()), withPhaseB.witnessPath(root))

        val withoutPhaseB =
            PointsToGraphSnapshot(
                reachableClasses = setOf("com/acme/App"),
                phaseAMethods = setOf(root, leaf),
                phaseBMethods = emptySet(),
                callEdges = emptyMap(),
                instantiatedTypes = emptySet(),
                dynamicProxyTuples = emptySet(),
                lambdaHostClasses = emptySet(),
                phase0PreInitClasses = emptySet(),
                methodEffectsMap = effects,
                witnessParents = mapOf(root to root),
            )
        assertEquals(withoutPhaseB.processEffects, withoutPhaseB.steadyStateEffects)
        assertEquals(listOf(root.toString()), withoutPhaseB.witnessPath(root))
    }

    @Test
    fun `AnalysisUniverseAdapter filters primitives arrays non-reachable types and handles isImplementationInvoked`() {
        val typeInt = AnalysisType("I", true, true)
        val typeArr = AnalysisType("[Ljava/lang/String;", true, true)
        val typeReachableOnly = AnalysisType("Lcom/acme/ReachableOnly;", false, true)
        val typeInstantiatedOnly = AnalysisType("Lcom/acme/InstOnly;", true, false)
        val typeUnused = AnalysisType("Lcom/acme/Unused;", false, false)
        val typeVoid = AnalysisType("V", false, false)

        val implInvokedOnly =
            AnalysisMethod(
                typeReachableOnly,
                "callMe",
                ResolvedSignature.fromList(listOf(typeInt, typeArr, AnalysisType("com.acme.DotType", false, false)), typeVoid),
                ClassFile.ACC_PUBLIC,
                false,
                true,
                emptyList(),
            )
        val implNativeDup =
            AnalysisMethod(
                typeReachableOnly,
                "callMe",
                ResolvedSignature.fromList(listOf(typeInt, typeArr, AnalysisType("com.acme.DotType", false, false)), typeVoid),
                ClassFile.ACC_PUBLIC or ClassFile.ACC_NATIVE,
                true,
                false,
                emptyList(),
            )
        val uninvoked =
            AnalysisMethod(
                typeUnused,
                "dead",
                ResolvedSignature.fromList(emptyList(), typeVoid),
                ClassFile.ACC_PUBLIC,
                false,
                false,
                emptyList(),
            )

        val data =
            AnalysisUniverseAdapter.convert(
                AnalysisUniverse(
                    listOf(typeInt, typeArr, typeReachableOnly, typeInstantiatedOnly, typeUnused),
                    listOf(implInvokedOnly, implNativeDup, uninvoked),
                ),
            )

        assertEquals(setOf("com/acme/ReachableOnly"), data.reachableClasses)
        assertEquals(setOf("com/acme/InstOnly"), data.instantiatedTypes)
        assertEquals(1, data.invokedMethods.size)
        val node = data.invokedMethods.single()
        assertEquals(
            MethodSignature("com/acme/ReachableOnly", "callMe", "(I[Ljava/lang/String;Lcom/acme/DotType;)V"),
            node.signature,
        )
        assertTrue(node.isNative)
    }

    @Test
    fun `AnalysisUniverseAdapter collectPhase0PreInitClasses handles epoll uring NetUtil and waiver`() {
        val waiver =
            SbobWaivers.WaiverEntry(
                id = "w-jni",
                caller = "com/acme/Native",
                escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
                justification = "test",
                phase0PreInitClass = "com/acme/CustomInit",
            )
        val preInit =
            AnalysisUniverseAdapter.collectPhase0PreInitClasses(
                reachable =
                    setOf(
                        "io/netty/channel/epoll/EpollEventLoop",
                        "io/netty/channel/uring/IoUringEventLoop",
                        "io/netty/util/NetUtil",
                        "com/acme/Plain",
                    ),
                matchedJniWaivers = setOf(waiver),
            )
        assertEquals(
            setOf(
                "com/acme/CustomInit",
                "io/netty/channel/epoll/Epoll",
                "io/netty/channel/uring/IoUring",
                "io/netty/util/NetUtil",
            ),
            preInit,
        )
        assertTrue(AnalysisUniverseAdapter.collectPhase0PreInitClasses(setOf("com/acme/Plain"), emptySet()).isEmpty())
    }

    @Test
    fun `NativeProfileGenerator handles default fallback options referenceDateUtc waivers and ioUring flag`(
        @TempDir tmp: Path,
    ) {
        val classesDir = tmp.resolve("classes")
        writeEmptyClass(classesDir, "com/acme/PlainEntry")
        val universe =
            ExplodedAotUniverse.openPreNativeClasspath(
                classesDirs = listOf(classesDir),
                dependencyJars = emptyList(),
                entryClass = "",
            )

        val root = MethodSignature("com/acme/PlainEntry", "main", "([Ljava/lang/String;)V")
        val snapshot =
            PointsToGraphSnapshot(
                reachableClasses = setOf("com/acme/PlainEntry"),
                phaseAMethods = setOf(root),
                phaseBMethods = setOf(root),
                callEdges = emptyMap(),
                instantiatedTypes = setOf("com/acme/PlainEntry"),
                dynamicProxyTuples = emptySet(),
                lambdaHostClasses = setOf("com/acme/PlainEntry"),
                phase0PreInitClasses = emptySet(),
                methodEffectsMap = mapOf(root to setOf(JvmEffect.JVM_EFFECT_IO_URING)),
                witnessParents = mapOf(root to null),
            )

        val res =
            NativeProfileGenerator.generateResult(
                classpathUniverse = universe,
                snapshot = snapshot,
                options =
                    GeneratorOptions(
                        packagingLayout = PackagingLayout.FAT_JAR,
                        nativeBinaryPath = "/opt/bin/plain",
                        architectures = listOf("arm64"),
                        referenceDateUtc = LocalDate.of(2026, 1, 15),
                        compiledActiveProfiles = listOf("prod", "linux"),
                    ),
                jdkVersion = "25",
            )

        assertEquals(RuntimeKind.GRAALVM_NATIVE, res.jvmProfile.runtimeKind)
        assertEquals(listOf(PackagingLayout.NATIVE_BINARY), res.jvmProfile.runtimeInvariants.allowedPackagingLayouts)
        assertEquals("", res.jvmProfile.subject.entryClass)
        assertEquals("/opt/bin/plain", res.jvmProfile.subject.nativeBinaryPath)
        assertEquals("arm64", res.jvmProfile.subject.analysisJdk.arch)
        assertEquals("2026-01-15", res.jvmProfile.audit.referenceDateUtc)
        assertEquals(listOf("linux", "prod"), res.jvmProfile.runtimeInvariants.compiledActiveProfiles)
        assertTrue(JvmEffect.JVM_EFFECT_IO_URING in res.processEffects)
        assertFalse(
            "io_uring_setup" in res.baseProfile.spec.subtract
            ?.syscalls
            .orEmpty(),
        )
    }
}
