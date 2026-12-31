package dev.mazewall.sbob.graalvm

import com.oracle.graal.pointsto.infrastructure.ResolvedSignature
import com.oracle.graal.pointsto.meta.AnalysisMethod
import com.oracle.graal.pointsto.meta.AnalysisType
import com.oracle.graal.pointsto.meta.AnalysisUniverse
import com.oracle.svm.hosted.FeatureImpl
import dev.mazewall.sbob.core.ExplodedAotUniverse
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.graalvm.internal.ForeignDowncallRegistrar
import dev.mazewall.sbob.schema.EscapeKind
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.RuntimeProfileCodec
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.SbobSealManifest
import dev.mazewall.sbob.schema.SbobWaivers
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.file.Files
import java.nio.file.Path

class PathBFeatureAndBenchmarkTest {
    @Test
    fun `Path B Feature afterAnalysis prunes unreachable branch and proves Effects Path B subset of Path A`(
        @TempDir tmp: Path,
    ) {
        val classesDir = tmp.resolve("exploded-classes")
        val outputDir = tmp.resolve("out-sbob")
        writePreNativeFixtureClasses(classesDir)

        val universe =
            ExplodedAotUniverse.openPreNativeClasspath(
                classesDirs = listOf(classesDir),
                dependencyJars = emptyList(),
                entryClass = "com/acme/orders/NativeApp",
            )

        val typeVoid = AnalysisType("V", false, false)
        val typeApp = AnalysisType("Lcom/acme/orders/NativeApp;", true, true)
        val typeFileSvc = AnalysisType("Lcom/acme/orders/FileReaderService;", true, true)
        val typeUnistd = AnalysisType("Lcom/oracle/svm/core/posix/headers/Unistd\$NoTransitions;", false, true)
        val typeStrArr = AnalysisType("[Ljava/lang/String;", true, true)

        val readCFunction =
            AnalysisMethod(
                typeUnistd,
                "read",
                ResolvedSignature.fromList(emptyList(), typeVoid),
                ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC or ClassFile.ACC_NATIVE,
                true,
                true,
                emptyList(),
            )
        val readFileMethod =
            AnalysisMethod(
                typeFileSvc,
                "readConfig",
                ResolvedSignature.fromList(emptyList(), typeVoid),
                ClassFile.ACC_PUBLIC,
                true,
                true,
                listOf(readCFunction),
            )
        val mainMethod =
            AnalysisMethod(
                typeApp,
                "main",
                ResolvedSignature.fromList(listOf(typeStrArr), typeVoid),
                ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                true,
                true,
                listOf(readFileMethod),
            )
        val analysisUniverse =
            AnalysisUniverse(
                listOf(typeApp, typeFileSvc, typeUnistd),
                listOf(mainMethod, readFileMethod, readCFunction),
            )

        System.setProperty(SbobNativeImageFeature.PROP_OUTPUT_DIR, outputDir.toString())
        System.setProperty(SbobNativeImageFeature.PROP_CLASSES_DIRS, classesDir.toString())
        System.setProperty(SbobNativeImageFeature.PROP_START_CLASS, "com/acme/orders/NativeApp")
        System.setProperty(SbobNativeImageFeature.PROP_NATIVE_BINARY_PATH, "/app/native-orders")
        try {
            SbobNativeImageFeature().afterAnalysis(FeatureImpl.AfterAnalysisAccessImpl(analysisUniverse))
        } finally {
            System.clearProperty(SbobNativeImageFeature.PROP_OUTPUT_DIR)
            System.clearProperty(SbobNativeImageFeature.PROP_CLASSES_DIRS)
            System.clearProperty(SbobNativeImageFeature.PROP_START_CLASS)
            System.clearProperty(SbobNativeImageFeature.PROP_NATIVE_BINARY_PATH)
        }

        val emittedJvm = SbobJvmProfile.fromYaml(Files.readString(outputDir.resolve(SbobSealManifest.PATH_JVM_YAML)))
        val emittedBase = RuntimeProfileCodec.fromYaml(Files.readString(outputDir.resolve(SbobSealManifest.PATH_BASE_YAML)))
        assertEquals(RuntimeKind.GRAALVM_NATIVE, emittedJvm.runtimeKind)
        assertEquals(listOf(PackagingLayout.NATIVE_BINARY), emittedJvm.runtimeInvariants.allowedPackagingLayouts)
        assertEquals(
            "/app/native-orders",
            emittedBase.spec.execs
            .single()
            .path,
        )
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in emittedJvm.processEffects.required)
        assertFalse(JvmEffect.JVM_EFFECT_PROCESS_EXEC in emittedJvm.processEffects.required)

        val snapshot = PointsToUniverseExtractor.fromAnalysisUniverse(analysisUniverse, universe)
        val readWitness =
            snapshot.witnessPath(
                MethodSignature("com/oracle/svm/core/posix/headers/Unistd\$NoTransitions", "read", "()V"),
            )
        assertEquals(3, readWitness.size)
        assertTrue(readWitness.first().contains("com/acme/orders/NativeApp#main"))
        assertTrue(readWitness.last().contains("Unistd\$NoTransitions#read"))

        val report = RtaVsPointsToBenchmark.compare(universe, snapshot)
        assertTrue(report.isSound)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in report.prunedEffectsByPointsTo)
        assertTrue("com/acme/orders/DeadExecHelper" in report.prunedClassesByPointsTo)
        assertTrue(report.toJson().contains("\"isSound\": true"))
    }

    @Test
    fun `SbobNativeImageFeature fails closed when outputDir is set without classesDirs or hosted access`(
        @TempDir tmp: Path,
    ) {
        val outputDir = tmp.resolve("fail-closed-out")
        val typeApp = AnalysisType("Lcom/acme/orders/NativeApp;", true, true)
        val analysisUniverse = AnalysisUniverse(listOf(typeApp), emptyList())

        System.setProperty(SbobNativeImageFeature.PROP_OUTPUT_DIR, outputDir.toString())
        System.clearProperty(SbobNativeImageFeature.PROP_CLASSES_DIRS)
        try {
            val missingClasses =
                assertThrows(SbobFailureException::class.java) {
                    SbobNativeImageFeature().afterAnalysis(FeatureImpl.AfterAnalysisAccessImpl(analysisUniverse))
                }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, missingClasses.exitCode)
            assertFalse(Files.exists(outputDir))

            val badAccess =
                assertThrows(SbobFailureException::class.java) {
                    SbobNativeImageFeature().afterAnalysis(object : org.graalvm.nativeimage.hosted.Feature.AfterAnalysisAccess {})
                }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, badAccess.exitCode)
        } finally {
            System.clearProperty(SbobNativeImageFeature.PROP_OUTPUT_DIR)
            System.clearProperty(SbobNativeImageFeature.PROP_CLASSES_DIRS)
        }
    }

    @Test
    fun `detects unsound RTA mismatch enforces native waiver fails closed on unmodeled native and registers FFM downcalls`(
        @TempDir tmp: Path,
    ) {
        val classesDir = tmp.resolve("exploded-classes")
        writePreNativeFixtureClasses(classesDir)
        val universe =
            ExplodedAotUniverse.openPreNativeClasspath(
                classesDirs = listOf(classesDir),
                dependencyJars = emptyList(),
                entryClass = "com/acme/orders/NativeApp",
            )

        val rogueSig = MethodSignature("com/acme/orders/RogueNative", "attach", "()V")
        val rogueSnapshot =
            PointsToUniverseExtractor.fromUniverseData(
                PointsToUniverseData(
                    instantiatedTypes = setOf("com/acme/orders/NativeApp", "com/acme/orders/RogueNative"),
                    reachableClasses = setOf("com/acme/orders/NativeApp", "com/acme/orders/RogueNative"),
                    invokedMethods =
                        listOf(
                            PointsToMethodNode(
                                signature = rogueSig,
                                isNative = true,
                                directCalleeEffects = setOf(JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX),
                            ),
                        ),
                ),
                classpathUniverse = null,
                waivers =
                    SbobWaivers(
                        waivers =
                            listOf(
                                SbobWaivers.WaiverEntry(
                                    id = "W-JNI-01",
                                    caller = rogueSig.toString(),
                                    escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
                                    declaredEffects = setOf(JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX),
                                    justification = "Test",
                                ),
                            ),
                    ),
            )
        assertEquals(listOf(rogueSig.toString()), rogueSnapshot.witnessPath(rogueSig))
        val unsoundEx = assertThrows(SbobFailureException::class.java) {
            RtaVsPointsToBenchmark.compare(universe, rogueSnapshot, enforceSoundness = true)
        }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, unsoundEx.exitCode)

        val unmodeledEx = assertThrows(SbobFailureException::class.java) {
            PointsToUniverseExtractor.fromUniverseData(
                PointsToUniverseData(
                    instantiatedTypes = setOf("com/acme/orders/NativeApp"),
                    reachableClasses = setOf("com/acme/orders/NativeApp"),
                    invokedMethods = listOf(PointsToMethodNode(rogueSig, isNative = true)),
                ),
            )
        }
        assertEquals(ExitCode.ERR_UNMODELED_NATIVE_METHOD, unmodeledEx.exitCode)

        var registeredCount = 0
        ForeignDowncallRegistrar.registerAll { _, _ -> registeredCount++ }
        assertTrue(registeredCount > MIN_EXPECTED_DOWNCALLS)
        assertHostedFeatureDuringSetup()

        val foreignJson = MazewallDowncallCatalog.renderForeignReachabilityMetadataJson()
        assertTrue(foreignJson.contains("\"foreign\""))
        assertTrue(foreignJson.contains("\"captureCallState\""))
        assertTrue(MazewallDowncallCatalog.downcalls.any { it.symbolName == "landlock_create_ruleset" })
        assertTrue(MazewallDowncallCatalog.downcalls.any { it.symbolName == "seccomp" })
        assertTrue(MazewallDowncallCatalog.downcalls.any { it.symbolName == "io_uring_register" })
    }

    private fun writePreNativeFixtureClasses(classesDir: Path) {
        val cf = ClassFile.of()
        writeClass(cf, classesDir, "com/acme/orders/NativeApp") { cb ->
            cb.withMethodBody(
                "main",
                MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
            ) { code ->
                code.new_(ClassDesc.ofInternalName("com/acme/orders/FileReaderService"))
                code.dup()
                code.invokespecial(ClassDesc.ofInternalName("com/acme/orders/FileReaderService"), "<init>", ConstantDescs.MTD_void)
                code.invokevirtual(ClassDesc.ofInternalName("com/acme/orders/FileReaderService"), "readConfig", ConstantDescs.MTD_void)
                code.iconst_0()
                val skipLabel = code.newLabel()
                code.ifeq(skipLabel)
                code.invokestatic(ClassDesc.ofInternalName("com/acme/orders/DeadExecHelper"), "spawn", ConstantDescs.MTD_void)
                code.labelBinding(skipLabel)
                code.return_()
            }
        }
        writeClass(cf, classesDir, "com/acme/orders/NativeApp__ApplicationContextInitializer") {}
        writeClass(cf, classesDir, "com/acme/orders/FileReaderService") { cb ->
            cb.withMethodBody("readConfig", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.ldc(code.constantPool().stringEntry("/etc/hostname"))
                code.iconst_0()
                code.anewarray(ConstantDescs.CD_String)
                code.invokestatic(
                    ClassDesc.ofInternalName("java/nio/file/Path"),
                    "of",
                    MethodTypeDesc.ofDescriptor("(Ljava/lang/String;[Ljava/lang/String;)Ljava/nio/file/Path;"),
                )
                code.invokestatic(
                    ClassDesc.ofInternalName("java/nio/file/Files"),
                    "readString",
                    MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Ljava/lang/String;"),
                )
                code.pop()
                code.return_()
            }
        }
        writeClass(cf, classesDir, "com/acme/orders/DeadExecHelper") { cb ->
            cb.withMethodBody("spawn", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.new_(ClassDesc.ofInternalName("java/lang/ProcessBuilder"))
                code.dup()
                code.iconst_0()
                code.anewarray(ConstantDescs.CD_String)
                code.invokespecial(
                    ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                    "<init>",
                    MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                )
                code.invokevirtual(
                    ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                    "start",
                    MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                )
                code.pop()
                code.return_()
            }
        }
    }

    private fun writeClass(
        cf: ClassFile,
        classesDir: Path,
        internalName: String,
        body: (java.lang.classfile.ClassBuilder) -> Unit,
    ) {
        val bytes =
            cf.build(ClassDesc.ofInternalName(internalName)) { cb ->
                cb.withVersion(CLASSFILE_MAJOR_25, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withSuperclass(ConstantDescs.CD_Object)
                cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                    code.aload(0)
                    code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                    code.return_()
                }
                body(cb)
            }
        val dest = classesDir.resolve("$internalName.class")
        Files.createDirectories(dest.parent)
        Files.write(dest, bytes)
    }

    private fun assertHostedFeatureDuringSetup() {
        val hostedError =
            runCatching {
                MazewallForeignAccessFeature().duringSetup(object : org.graalvm.nativeimage.hosted.Feature.DuringSetupAccess {})
            }.exceptionOrNull()
        if (hostedError != null) {
            assertTrue(
                hostedError is Error && hostedError.message.orEmpty().contains("ImageSingletons"),
                "Unexpected error from MazewallForeignAccessFeature.duringSetup: $hostedError",
            )
        }
    }

    private companion object {
        const val CLASSFILE_MAJOR_25 = 69
        const val MIN_EXPECTED_DOWNCALLS = 20
    }
}
