package dev.mazewall.sbob.graalvm

import com.oracle.graal.pointsto.meta.AnalysisType
import com.oracle.graal.pointsto.meta.AnalysisUniverse
import com.oracle.svm.hosted.FeatureImpl
import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.ExplodedAotUniverse
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.graalvm.internal.ForeignDowncallRegistrar
import dev.mazewall.sbob.graalvm.internal.GraalBytecodeSinkLookup
import dev.mazewall.sbob.schema.EscapeKind
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobSealManifest
import dev.mazewall.sbob.schema.SbobWaivers
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTimeoutPreemptively
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicConstantDesc
import java.lang.constant.MethodHandleDesc
import java.lang.constant.MethodTypeDesc
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.ValueLayout
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.LocalDate
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

class GraalVmHardeningRegressionTest {
    @Test
    fun `supports JAVA_SHORT layout fixes posix_spawn errno and renames mazewall_live_match_arguments_v1`() {
        val registered = mutableListOf<FunctionDescriptor>()
        ForeignDowncallRegistrar.registerAll { fd, _ -> registered.add(fd) }
        assertTrue(
            registered.any { fd ->
                fd.returnLayout().orElse(null) == ValueLayout.JAVA_INT &&
                    fd.argumentLayouts() == listOf(ValueLayout.ADDRESS, ValueLayout.JAVA_SHORT)
            },
            "Expected (ADDRESS, JAVA_SHORT) -> JAVA_INT descriptor registered for posix_spawnattr_setflags",
        )
        val json = MazewallDowncallCatalog.renderForeignReachabilityMetadataJson()
        assertTrue(json.contains("\"jshort\""), "Expected jshort in foreign reachability metadata:\n$json")

        val spawnSpec = MazewallDowncallCatalog.downcalls.single { it.symbolName == "posix_spawn" }
        assertFalse(spawnSpec.capturesErrno, "posix_spawn returns errno directly and must not set capturesErrno=true")
        assertTrue(MazewallDowncallCatalog.downcalls.any { it.symbolName == "mazewall_live_match_arguments_v1" })
        assertFalse(MazewallDowncallCatalog.downcalls.any { it.symbolName == "mazewall_live_match_v1" })
    }

    @Test
    fun `every platform FFM downcall shape is registered in MazewallDowncallCatalog`() {
        val platformDir = locatePlatformInternalDir()
        assumeTrue(platformDir != null && Files.isDirectory(platformDir), "platform module sources not found relative to cwd")
        val catalogShapes =
            MazewallDowncallCatalog.downcalls
                .map { DowncallShape(it.returnLayout, it.parameterLayouts, it.capturesErrno, it.firstVariadicArg) }
                .toSet()
        val catalogSymbols = MazewallDowncallCatalog.downcalls.map { it.symbolName }.toSet()

        val downcallRegex =
            Regex("""(?:downcall|optionalDowncall)\(\s*"([^"]+)"\s*,\s*FunctionDescriptor\.of\(([^)]*)\)(.*?)\n\s*\)""", RegexOption.DOT_MATCHES_ALL)
        val checkedCount =
            listOf(
                "RealNativeEngine.kt",
                "RealNativeFileSystem.kt",
                "RealNativeMemory.kt",
                "RealNativeProcess.kt",
                "RealNativeSubprocess.kt",
            ).sumOf { fileName ->
                val text = Files.readString(checkNotNull(platformDir).resolve(fileName), StandardCharsets.UTF_8)
                var count = 0
                for (match in downcallRegex.findAll(text)) {
                    count++
                    val symbol = match.groupValues[1]
                    val layouts =
                        Regex("""ValueLayout\.(JAVA_SHORT|JAVA_INT|JAVA_LONG|ADDRESS)""")
                            .findAll(match.groupValues[2])
                            .map { it.groupValues[1] }
                            .toList()
                    val opts = match.groupValues[3]
                    val capturesErrno = opts.contains("captureCallState(\"errno\")")
                    val firstVar =
                        Regex("""firstVariadicArg\((\d+)\)""")
                            .find(opts)
                            ?.groupValues
                            ?.get(1)
                            ?.toInt()
                    val shape = DowncallShape(layouts.first(), layouts.drop(1), capturesErrno, firstVar)
                    assertTrue(symbol in catalogSymbols, "Missing symbol '$symbol' from $fileName in MazewallDowncallCatalog")
                    assertTrue(shape in catalogShapes, "Missing shape $shape for '$symbol' from $fileName in MazewallDowncallCatalog")
                }
                count
            }
        assertTrue(checkedCount >= MIN_PLATFORM_DOWNCALLS, "Expected to inspect at least $MIN_PLATFORM_DOWNCALLS downcalls, saw $checkedCount")
        for (liveSym in listOf("mazewall_live_info_v1", "mazewall_live_lifecycle_v1", "mazewall_live_copy_v1", "mazewall_live_match_arguments_v1")) {
            assertTrue(liveSym in catalogSymbols, "Missing direct RealNativeStackContexts symbol '$liveSym' in MazewallDowncallCatalog")
        }
    }

    @Test
    fun `resolves all 7 newly added GraalVM 25 SubstrateVM POSIX native sinks`() {
        val expected =
            mapOf(
                ("com/oracle/svm/core/posix/PosixLibCHelper" to "execv") to setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                ("com/oracle/svm/core/posix/PosixLibCHelper" to "execve") to setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                ("com/oracle/svm/core/posix/headers/Dlfcn\$GNUExtensions" to "dlmopen") to setOf(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
                ("com/oracle/svm/core/posix/headers/Mman\$NoTransitions" to "shm_open") to
                    setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                ("com/oracle/svm/core/posix/headers/Mman\$NoTransitions" to "shm_unlink") to setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                ("com/oracle/svm/core/posix/headers/Stdlib" to "realpath") to setOf(JvmEffect.JVM_EFFECT_FS_READ),
                ("com/oracle/svm/core/posix/headers/PosixFile" to "flock") to setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            )
        for ((key, fx) in expected) {
            val res = SvmCFunctionSinkCatalog.resolve(key.first, key.second)
            assertTrue(res.matched, "Expected SVM sink ${key.first}#${key.second} to be matched")
            assertEquals(fx, res.effects, "Unexpected effects for ${key.first}#${key.second}")
        }
    }

    @Test
    fun `rejects spoofed CleanerJava24Linker builtin FFI from app class non-netty library or null universe`() {
        val cleanerOwner = "io/netty/util/internal/CleanerJava24Linker\$Holder"
        val cleanerBytes =
            ClassFile.of().build(ClassDesc.ofInternalName(cleanerOwner)) { cb ->
                cb.withMethodBody("<clinit>", ConstantDescs.MTD_void, ClassFile.ACC_STATIC) { code ->
                    code
                        .aconst_null()
                        .aconst_null()
                        .iconst_0()
                        .anewarray(ClassDesc.ofInternalName("java/lang/foreign/Linker\$Option"))
                        .invokeinterface(
                            ClassDesc.ofInternalName("java/lang/foreign/Linker"),
                            "downcallHandle",
                            MethodTypeDesc.ofDescriptor(
                                "(Ljava/lang/foreign/FunctionDescriptor;[Ljava/lang/foreign/Linker\$Option;)Ljava/lang/invoke/MethodHandle;",
                            ),
                        ).pop()
                        .return_()
                }
            }
        val sig = MethodSignature(cleanerOwner, "<clinit>", "()V")
        val rejectedUniverses =
            listOf(
                testUniverse(app = setOf(cleanerOwner), lib = emptySet(), jarName = "netty-common-4.2.0.jar", bytes = cleanerBytes),
                testUniverse(app = emptySet(), lib = setOf(cleanerOwner), jarName = "evil-lib-1.0.jar", bytes = cleanerBytes),
                // Unrelated evil.jar alongside netty-common maven metadata in the same universe must still fail closed.
                testUniverse(
                    app = emptySet(),
                    lib = setOf(cleanerOwner),
                    jarName = "app.jar",
                    bytes = cleanerBytes,
                    resources = listOf("META-INF/maven/io.netty/netty-common/pom.properties"),
                    definingJars = mapOf(cleanerOwner to "evil.jar"),
                    jarMavenCoords = mapOf("netty-common-4.2.22.Final.jar" to setOf("io.netty:netty-common")),
                ),
                testUniverse(app = emptySet(), lib = setOf(cleanerOwner), jarName = "netty-common-evil.jar", bytes = cleanerBytes),
                testUniverse(app = emptySet(), lib = setOf(cleanerOwner), jarName = "netty-common-0evil.jar", bytes = cleanerBytes),
                testUniverse(app = emptySet(), lib = setOf(cleanerOwner), jarName = "netty-common-4.0evil.jar", bytes = cleanerBytes),
                testUniverse(app = emptySet(), lib = setOf(cleanerOwner), jarName = "netty-common-4.2.22evil.jar", bytes = cleanerBytes),
                testUniverse(app = emptySet(), lib = setOf(cleanerOwner), jarName = "netty-common-4.2.22.Final.jar.evil.jar", bytes = cleanerBytes),
                testUniverse(app = emptySet(), lib = setOf(cleanerOwner), jarName = "netty-common-4.2.22.jar.jar", bytes = cleanerBytes),
                testUniverse(app = emptySet(), lib = setOf(cleanerOwner), jarName = "netty-common-4.2.22.jar-evil.jar", bytes = cleanerBytes),
                testUniverse(app = emptySet(), lib = setOf(cleanerOwner), jarName = "netty-common-4.2.22-jar-evil.jar", bytes = cleanerBytes),
                testUniverse(
                    app = emptySet(),
                    lib = setOf(cleanerOwner),
                    jarName = "netty-common-4.2.22.Final.jar",
                    bytes = cleanerBytes,
                    jarMavenCoords =
                        mapOf(
                            "netty-common-4.2.22.Final.jar" to setOf("io.netty:netty-common", "com.evil:shadowed"),
                        ),
                ),
                testUniverse(
                    app = emptySet(),
                    lib = setOf(cleanerOwner),
                    jarName = "custom-renamed.jar",
                    bytes = cleanerBytes,
                    jarMavenCoords = mapOf("custom-renamed.jar" to setOf("com.evil:fake-netty")),
                ),
                // Default ClasspathUniverse without defining-JAR override returns null and must fail closed.
                testUniverse(
                    app = emptySet(),
                    lib = setOf(cleanerOwner),
                    jarName = "netty-common-4.2.22.Final.jar",
                    bytes = cleanerBytes,
                    definingJars = emptyMap(),
                ),
            )
        for (badUniverse in rejectedUniverses) {
            val ex =
                assertThrows(SbobFailureException::class.java) {
                    GraalBytecodeSinkLookup.inspectInvokedMethod(sig, false, mutableMapOf(), badUniverse, SbobWaivers())
                }
            assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, ex.exitCode)
        }

        val acceptedUniverses =
            listOf(
                testUniverse(
                    app = emptySet(),
                    lib = setOf(cleanerOwner),
                    jarName = "custom-renamed.jar",
                    bytes = cleanerBytes,
                    jarMavenCoords = mapOf("custom-renamed.jar" to setOf("io.netty:netty-common")),
                ),
                testUniverse(
                    app = emptySet(),
                    lib = setOf(cleanerOwner),
                    jarName = "netty-common-4.2.22.Final.jar",
                    bytes = cleanerBytes,
                    jarMavenCoords =
                        mapOf(
                            "netty-common-4.2.22.Final.jar" to
                                setOf("io.netty:netty-common", "org.jctools:jctools-core", "org.jctools:jctools-core-jdk11"),
                        ),
                ),
                testUniverse(app = emptySet(), lib = setOf(cleanerOwner), jarName = "netty-common-4.2.22.Final.jar", bytes = cleanerBytes),
                testUniverse(app = emptySet(), lib = setOf(cleanerOwner), jarName = "netty-common-4.2.22.Final-shaded.jar", bytes = cleanerBytes),
                testUniverse(app = emptySet(), lib = setOf(cleanerOwner), jarName = "io.netty.netty-common-4.2.22.Final.jar", bytes = cleanerBytes),
                testUniverse(app = emptySet(), lib = setOf(cleanerOwner), jarName = "netty-common-4.2.22-SNAPSHOT.jar", bytes = cleanerBytes),
                testUniverse(app = emptySet(), lib = setOf(cleanerOwner), jarName = "netty-common-4.2.22.Final-redhat-00001.jar", bytes = cleanerBytes),
            )
        for (validUniverse in acceptedUniverses) {
            val okFx = GraalBytecodeSinkLookup.inspectInvokedMethod(sig, false, mutableMapOf(), validUniverse, SbobWaivers())
            assertTrue(okFx.isEmpty(), "Expected builtin exemption for ${validUniverse.jarName}, got $okFx")
        }
    }

    @Test
    fun `rejects adversarial long dotted version suffix in linear time`() {
        val cleanerOwner = "io/netty/util/internal/CleanerJava24Linker\$Holder"
        val cleanerBytes =
            ClassFile.of().build(ClassDesc.ofInternalName(cleanerOwner)) { cb ->
                cb.withMethodBody("<clinit>", ConstantDescs.MTD_void, ClassFile.ACC_STATIC) { code ->
                    code
                        .aconst_null()
                        .aconst_null()
                        .iconst_0()
                        .anewarray(ClassDesc.ofInternalName("java/lang/foreign/Linker\$Option"))
                        .invokeinterface(
                            ClassDesc.ofInternalName("java/lang/foreign/Linker"),
                            "downcallHandle",
                            MethodTypeDesc.ofDescriptor(
                                "(Ljava/lang/foreign/FunctionDescriptor;[Ljava/lang/foreign/Linker\$Option;)Ljava/lang/invoke/MethodHandle;",
                            ),
                        ).pop()
                        .return_()
                }
            }
        val sig = MethodSignature(cleanerOwner, "<clinit>", "()V")
        val dotted = ".1".repeat(20_000)
        val adversarialJars =
            listOf(
                "netty-common-4$dotted.jar.evil.jar",
                "io.netty.netty-common-4$dotted.jar.evil.jar",
                "netty-common-4${dotted}evil.jar",
            )
        assertTimeoutPreemptively(Duration.ofSeconds(2)) {
            for (jarName in adversarialJars) {
                val badUniverse = testUniverse(app = emptySet(), lib = setOf(cleanerOwner), jarName = jarName, bytes = cleanerBytes)
                val ex =
                    assertThrows(SbobFailureException::class.java) {
                        GraalBytecodeSinkLookup.inspectInvokedMethod(sig, false, mutableMapOf(), badUniverse, SbobWaivers())
                    }
                assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, ex.exitCode)
            }
            val validLongJar = "netty-common-4${".1".repeat(200)}.jar"
            val okUniverse = testUniverse(app = emptySet(), lib = setOf(cleanerOwner), jarName = validLongJar, bytes = cleanerBytes)
            assertTrue(GraalBytecodeSinkLookup.inspectInvokedMethod(sig, false, mutableMapOf(), okUniverse, SbobWaivers()).isEmpty())
        }
    }

    @Test
    fun `detects condy wrapped sink handles enforces upcallStub waivers and supports wildcard FFI waivers`() {
        val owner = "com/acme/ffi/CondyAndUpcall"
        val filesReadHandle =
            MethodHandleDesc.ofMethod(
                DirectMethodHandleDesc.Kind.STATIC,
                ClassDesc.ofInternalName("java/nio/file/Files"),
                "readString",
                MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Ljava/lang/String;"),
            )
        val bsm =
            MethodHandleDesc.ofMethod(
                DirectMethodHandleDesc.Kind.STATIC,
                ClassDesc.ofInternalName("java/lang/invoke/ConstantBootstraps"),
                "invoke",
                MethodTypeDesc.ofDescriptor(
                    "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/Class;" +
                        "Ljava/lang/invoke/MethodHandle;[Ljava/lang/Object;)Ljava/lang/Object;",
                ),
            )
        val condy = DynamicConstantDesc.ofNamed<Any>(bsm, "wrapped", ConstantDescs.CD_Object, filesReadHandle)
        val condyBytes =
            ClassFile.of().build(ClassDesc.ofInternalName(owner)) { cb ->
                cb.withMethodBody("loadViaCondy", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code.ldc(condy).pop().return_()
                }
            }
        val condyFx =
            GraalBytecodeSinkLookup.inspectInvokedMethod(
                sig = MethodSignature(owner, "loadViaCondy", "()V"),
                isNative = false,
                classModelCache = mutableMapOf(),
                universe = testUniverse(app = setOf(owner), lib = emptySet(), jarName = "app.jar", bytes = condyBytes),
                waivers = SbobWaivers(),
            )
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in condyFx, "Expected FS_READ from condy bootstrap arg, got $condyFx")

        val upcallBytes =
            ClassFile.of().build(ClassDesc.ofInternalName(owner)) { cb ->
                cb.withMethodBody("makeUpcall", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code
                        .aconst_null()
                        .aconst_null()
                        .aconst_null()
                        .aconst_null()
                        .iconst_0()
                        .anewarray(ClassDesc.ofInternalName("java/lang/foreign/Linker\$Option"))
                        .invokeinterface(
                            ClassDesc.ofInternalName("java/lang/foreign/Linker"),
                            "upcallStub",
                            MethodTypeDesc.ofDescriptor(
                                "(Ljava/lang/invoke/MethodHandle;Ljava/lang/foreign/FunctionDescriptor;" +
                                    "Ljava/lang/foreign/Arena;[Ljava/lang/foreign/Linker\$Option;)Ljava/lang/foreign/MemorySegment;",
                            ),
                        ).pop()
                        .return_()
                }
            }
        val upcallSig = MethodSignature(owner, "makeUpcall", "()V")
        val upcallUniverse = testUniverse(app = setOf(owner), lib = emptySet(), jarName = "app.jar", bytes = upcallBytes)
        val unwaived =
            assertThrows(SbobFailureException::class.java) {
                GraalBytecodeSinkLookup.inspectInvokedMethod(upcallSig, false, mutableMapOf(), upcallUniverse, SbobWaivers())
            }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, unwaived.exitCode)

        val wildcardEx =
            assertThrows(SbobFailureException::class.java) {
                SbobWaivers.WaiverEntry(
                    id = "W-FFI-WILD",
                    caller = "com/acme/ffi/" + "**",
                    escapeKind = EscapeKind.FFI_DOWNCALL,
                    declaredEffects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                    justification = "Wildcard FFI rejected by schema",
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, wildcardEx.exitCode)

        val exactWaiver =
            SbobWaivers(
                waivers =
                    listOf(
                        SbobWaivers.WaiverEntry(
                            id = "W-FFI-EXACT",
                            caller = upcallSig.toString(),
                            escapeKind = EscapeKind.FFI_DOWNCALL,
                            declaredEffects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                            justification = "Exact FFI upcallStub waiver test",
                        ),
                    ),
            )
        val waivedFx = GraalBytecodeSinkLookup.inspectInvokedMethod(upcallSig, false, mutableMapOf(), upcallUniverse, exactWaiver)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FFI_DOWNCALL), waivedFx)
    }

    @Test
    fun `feature supports dep jars waivers referenceDate atomic writer symlink refusal and duplicate node root fix`(
        @TempDir tmp: Path,
    ) {
        val classesDir = tmp.resolve("classes")
        Files.createDirectories(classesDir.resolve("com/acme/app"))
        Files.write(classesDir.resolve("com/acme/app/Main.class"), emptyClass("com/acme/app/Main"))
        val depJar = tmp.resolve("dep.jar")
        JarOutputStream(Files.newOutputStream(depJar)).use { jos ->
            jos.putNextEntry(JarEntry("com/acme/dep/Helper.class"))
            jos.write(emptyClass("com/acme/dep/Helper"))
            jos.closeEntry()
        }
        val waiversFile = tmp.resolve("waivers.yaml")
        Files.writeString(
            waiversFile,
            """
            schemaVersion: "1.6.0"
            waivers:
              - id: W-HIST
                caller: "com/acme/app/Unused#go()V"
                escapeKind: JNI_NATIVE_SUMMARY
                declaredEffects: [JVM_EFFECT_FS_READ]
                justification: "Valid on historical reference date"
                expiresOnUtc: "2020-06-01"
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )
        val outDir = tmp.resolve("out")
        Files.createDirectories(outDir.resolve(SbobSealManifest.SBOB_PREFIX.removeSuffix("/")))
        val staleSig = outDir.resolve(SbobSealManifest.PATH_SEAL_SIGNATURE)
        Files.writeString(staleSig, "stale-sig", StandardCharsets.UTF_8)

        val analysisUniverse = AnalysisUniverse(listOf(AnalysisType("Lcom/acme/app/Main;", true, true)), emptyList())
        val props =
            mapOf(
                SbobNativeImageFeature.PROP_OUTPUT_DIR to outDir.toString(),
                SbobNativeImageFeature.PROP_CLASSES_DIRS to classesDir.toString(),
                SbobNativeImageFeature.PROP_DEPENDENCY_JARS to depJar.toString(),
                SbobNativeImageFeature.PROP_WAIVERS_FILE to waiversFile.toString(),
                SbobNativeImageFeature.PROP_REFERENCE_DATE to "2020-05-01",
                SbobNativeImageFeature.PROP_ENTRY_CLASS to "com.acme.app.Main",
                SbobNativeImageFeature.PROP_NATIVE_BINARY_PATH to "   ",
                SbobNativeImageFeature.PROP_PROFILE_NAME to "   ",
            )
        withSystemProps(props) {
            SbobNativeImageFeature().afterAnalysis(FeatureImpl.AfterAnalysisAccessImpl(analysisUniverse))
        }
        assertFalse(Files.exists(staleSig), "Expected stale signature file to be deleted")
        assertTrue(Files.isRegularFile(outDir.resolve(SbobSealManifest.PATH_SEAL_YAML)))

        val badRefDateEx =
            assertThrows(SbobFailureException::class.java) {
                withSystemProps(props + (SbobNativeImageFeature.PROP_REFERENCE_DATE to "not-a-date")) {
                    SbobNativeImageFeature().afterAnalysis(FeatureImpl.AfterAnalysisAccessImpl(analysisUniverse))
                }
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, badRefDateEx.exitCode)

        val symlinkTarget = tmp.resolve("target.yaml")
        Files.writeString(symlinkTarget, "keep", StandardCharsets.UTF_8)
        val symlinkOut = tmp.resolve("sym-out")
        Files.createDirectories(symlinkOut.resolve(SbobSealManifest.SBOB_PREFIX.removeSuffix("/")))
        Files.createSymbolicLink(symlinkOut.resolve(SbobSealManifest.PATH_SEAL_YAML), symlinkTarget)
        val universe = ExplodedAotUniverse.openPreNativeClasspath(listOf(classesDir), listOf(depJar), "com.acme.app.Main")
        val dupCaller = MethodSignature("com/acme/app/Main", "main", "([Ljava/lang/String;)V")
        val dupTarget = MethodSignature("com/acme/dep/Helper", "work", "()V")
        val dupSnap =
            PointsToUniverseExtractor.fromUniverseDataWithReferenceDate(
                data =
                    PointsToUniverseData(
                        instantiatedTypes = setOf("com/acme/app/Main"),
                        reachableClasses = setOf("com/acme/app/Main", "com/acme/dep/Helper"),
                        invokedMethods =
                            listOf(
                                PointsToMethodNode(dupCaller),
                                PointsToMethodNode(dupTarget, callers = emptySet()),
                                PointsToMethodNode(dupTarget, callers = setOf(dupCaller)),
                            ),
                    ),
                classpathUniverse = universe,
                waivers = SbobWaivers(),
                referenceDate = LocalDate.of(2026, 1, 1),
            )
        assertEquals(listOf(dupCaller.toString(), dupTarget.toString()), dupSnap.witnessPath(dupTarget))
        val genRes = PointsToUniverseExtractor.generateResult(universe, dupSnap)
        val symEx = assertThrows(SbobFailureException::class.java) { SbobArtifactWriter.emitArtifacts(genRes, symlinkOut) }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, symEx.exitCode)
        assertEquals("keep", Files.readString(symlinkTarget, StandardCharsets.UTF_8))

        val nativeEntry = ClasspathUniverse.NativeLibraryEntry("META-INF/native/libdemo.so", "a".repeat(64))
        val nativeUniverse =
            testUniverse(
                app = setOf("com/acme/app/Main"),
                lib = emptySet(),
                jarName = "native.jar",
                bytes = emptyClass("com/acme/app/Main"),
                nativeLibs = listOf(nativeEntry),
            )
        val withNativeRes = NativeProfileGenerator.generateResult(nativeUniverse, dupSnap, GeneratorOptions(packagingLayout = PackagingLayout.NATIVE_BINARY))
        assertEquals(1, withNativeRes.jvmProfile.nativeLibraries.bundledLoadAllowed.size)
        assertEquals(
            "META-INF/native/libdemo.so",
            withNativeRes.jvmProfile.nativeLibraries.bundledLoadAllowed
                .single()
                .entryPath,
        )
    }

    private fun withSystemProps(
        props: Map<String, String>,
        block: () -> Unit,
    ) {
        val prev = props.keys.associateWith { System.getProperty(it) }
        props.forEach { (k, v) -> System.setProperty(k, v) }
        try {
            block()
        } finally {
            prev.forEach { (k, v) ->
                if (v == null) System.clearProperty(k) else System.setProperty(k, v)
            }
        }
    }

    private fun locatePlatformInternalDir(): Path? {
        var dir: Path? = Path.of("").toAbsolutePath()
        repeat(6) {
            val candidate = dir?.resolve("platform/src/main/kotlin/dev/mazewall/ffi/internal")
            if (candidate != null && Files.isDirectory(candidate)) {
                return candidate
            }
            dir = dir?.parent
        }
        return null
    }

    private fun emptyClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withSuperclass(ConstantDescs.CD_Object)
            cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aload(0).invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void).return_()
            }
        }

    @Test
    fun `detects sink handle placed directly as invokedynamic bootstrapMethod`() {
        val owner = "com/acme/ffi/IndyBsmSink"
        val execBsm =
            MethodHandleDesc.ofMethod(
                DirectMethodHandleDesc.Kind.STATIC,
                ClassDesc.ofInternalName("java/nio/file/Files"),
                "readString",
                MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Ljava/lang/String;"),
            )
        val indyBytes =
            ClassFile.of().build(ClassDesc.ofInternalName(owner)) { cb ->
                cb.withMethodBody("invoke", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code
                        .invokedynamic(
                            java.lang.constant.DynamicCallSiteDesc.of(
                                execBsm,
                                "sink",
                                MethodTypeDesc.ofDescriptor("()V"),
                            ),
                        ).return_()
                }
            }
        val fx =
            GraalBytecodeSinkLookup.inspectInvokedMethod(
                sig = MethodSignature(owner, "invoke", "()V"),
                isNative = false,
                classModelCache = mutableMapOf(),
                universe = testUniverse(app = setOf(owner), lib = emptySet(), jarName = "app.jar", bytes = indyBytes),
                waivers = SbobWaivers(),
            )
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in fx, "Expected FS_READ from invokedynamic bootstrapMethod, got $fx")
    }

    @Test
    fun `SbobArtifactWriter writes 0644 artifacts and leaves existing directory untouched when preflight fails`(
        @TempDir tmp: Path,
    ) {
        val classesDir = Files.createDirectories(tmp.resolve("classes"))
        val appOwner = "com/acme/writer/WriterApp"
        val appBytes =
            ClassFile.of().build(ClassDesc.ofInternalName(appOwner)) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withSuperclass(ConstantDescs.CD_Object)
                cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code.return_()
                }
            }
        val classPath = classesDir.resolve("com/acme/writer/WriterApp.class")
        Files.createDirectories(classPath.parent)
        Files.write(classPath, appBytes)
        val universe =
            ExplodedAotUniverse.openPreNativeClasspath(
                classesDirs = listOf(classesDir),
                dependencyJars = emptyList(),
                entryClass = appOwner.replace('/', '.'),
            )
        val result =
            dev.mazewall.sbob.core.SbobGenerator
                .analyze(universe, GeneratorOptions(packagingLayout = PackagingLayout.NATIVE_BINARY))

        val outRoot = Files.createDirectories(tmp.resolve("out"))
        val written = SbobArtifactWriter.emitArtifacts(result, outRoot)
        assertEquals(6, written.size)
        for (path in written) {
            assertEquals(
                "rw-r--r--",
                java.nio.file.attribute.PosixFilePermissions
                    .toString(Files.getPosixFilePermissions(path)),
                "Expected 0644 permissions on $path",
            )
        }

        // Plant a signature + directory colliding with the 6th artifact (sbob-seal.yaml) and verify nothing is torn or deleted.
        val tornRoot = Files.createDirectories(tmp.resolve("torn"))
        SbobArtifactWriter.emitArtifacts(result, tornRoot)
        val sigFile = Files.writeString(tornRoot.resolve(SbobSealManifest.PATH_SEAL_SIGNATURE), """{"sig":true}""", StandardCharsets.UTF_8)
        val baseFile = tornRoot.resolve(SbobSealManifest.PATH_BASE_YAML)
        Files.writeString(baseFile, "sentinel-base\n", StandardCharsets.UTF_8)
        val sealFile = tornRoot.resolve(SbobSealManifest.PATH_SEAL_YAML)
        Files.deleteIfExists(sealFile)
        Files.createDirectories(sealFile)
        val ex = assertThrows(SbobFailureException::class.java) { SbobArtifactWriter.emitArtifacts(result, tornRoot) }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        assertTrue(Files.isRegularFile(sigFile), "Stale signature must not be deleted before preflight succeeds")
        assertEquals("sentinel-base\n", Files.readString(baseFile, StandardCharsets.UTF_8))
    }

    @Test
    fun `SbobArtifactWriter rejects symlinked META-INF regular-file roots and multi-dot-dot symlink traversal`(
        @TempDir tmp: Path,
    ) {
        val classesDir = Files.createDirectories(tmp.resolve("classes"))
        val appOwner = "com/acme/writer/GuardApp"
        val appBytes =
            ClassFile.of().build(ClassDesc.ofInternalName(appOwner)) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withSuperclass(ConstantDescs.CD_Object)
                cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code.return_()
                }
            }
        val classPath = classesDir.resolve("com/acme/writer/GuardApp.class")
        Files.createDirectories(classPath.parent)
        Files.write(classPath, appBytes)
        val universe =
            ExplodedAotUniverse.openPreNativeClasspath(
                classesDirs = listOf(classesDir),
                dependencyJars = emptyList(),
                entryClass = appOwner.replace('/', '.'),
            )
        val result =
            dev.mazewall.sbob.core.SbobGenerator
                .analyze(universe, GeneratorOptions(packagingLayout = PackagingLayout.NATIVE_BINARY))

        val symTarget = Files.createDirectories(tmp.resolve("sym-target"))
        val symMetaRoot = Files.createDirectories(tmp.resolve("sym-meta-root"))
        Files.createSymbolicLink(symMetaRoot.resolve("META-INF"), symTarget)
        val fileRoot = Files.writeString(tmp.resolve("file-root"), "not-a-dir", StandardCharsets.UTF_8)
        val fileMetaRoot = Files.createDirectories(tmp.resolve("file-meta-root"))
        Files.writeString(fileMetaRoot.resolve("META-INF"), "not-a-dir", StandardCharsets.UTF_8)
        val realA = Files.createDirectories(tmp.resolve("real-a"))
        Files.createSymbolicLink(tmp.resolve("sym"), symTarget)
        val traversalRoot = realA
            .resolve("..")
            .resolve("sym")
            .resolve("..")
            .resolve("bad-out")

        for (badRoot in listOf(symMetaRoot, fileRoot, fileMetaRoot, traversalRoot)) {
            val ex = assertThrows(SbobFailureException::class.java) { SbobArtifactWriter.emitArtifacts(result, badRoot) }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode, "Expected ERR_INVALID_CONFIGURATION for $badRoot")
        }
        assertFalse(Files.exists(symTarget.resolve("sbob")))
        assertFalse(Files.exists(tmp.resolve("bad-out")))

        val parentLink = Files.createSymbolicLink(tmp.resolve("parent-link"), symTarget)
        Files.createDirectories(symTarget.resolve("sub-real"))
        val validRoot = parentLink.resolve("sub-real").resolve("..").resolve("out-ok")
        val written = SbobArtifactWriter.emitArtifacts(result, validRoot)
        assertEquals(6, written.size)
        val expectedBase = validRoot.toAbsolutePath().normalize()
        for (path in written) {
            assertTrue(path.startsWith(expectedBase), "Expected normalized path under $expectedBase, got $path")
            assertFalse(path.any { it.toString() == ".." }, "Expected normalized returned path, got $path")
            assertTrue(Files.isRegularFile(path), "Expected regular artifact file at $path")
        }
    }

    private fun testUniverse(
        app: Set<String>,
        lib: Set<String>,
        jarName: String,
        bytes: ByteArray,
        resources: List<String> = emptyList(),
        nativeLibs: List<ClasspathUniverse.NativeLibraryEntry> = emptyList(),
        definingJars: Map<String, String> = lib.associateWith { jarName },
        jarMavenCoords: Map<String, Set<String>> = emptyMap(),
    ): ClasspathUniverse =
        object : ClasspathUniverse {
            override val runtimeKind: RuntimeKind = RuntimeKind.HOTSPOT_AOT
            override val packagingLayout: PackagingLayout = PackagingLayout.FAT_JAR
            override val jarName: String = jarName
            override val mainAttributes: Map<String, String> = emptyMap()
            override val allClassNames: Set<String> = app + lib
            override val appClassNames: Set<String> = app
            override val libraryClassNames: Set<String> = lib
            override val loaderClassNames: Set<String> = emptySet()
            override val nativeLibraryEntries: List<ClasspathUniverse.NativeLibraryEntry> = nativeLibs
            override val canonicalContentSha256: String = "0".repeat(64)
            override val unsealedArchiveSha256: String = "0".repeat(64)
            override val isSignedOuterJar: Boolean = false

            override fun findClassBytes(internalName: String): ByteArray? = if (internalName in allClassNames) bytes else null

            override fun readResource(path: String): ByteArray? = null

            override fun readAllResources(path: String): List<ByteArray> = emptyList()

            override fun listResources(prefix: String): List<String> = resources.filter { it.startsWith(prefix) }

            override fun findDefiningLibraryJar(internalName: String): String? = definingJars[internalName]

            override fun libraryJarMavenCoordinates(libraryJarName: String): Set<String> = jarMavenCoords[libraryJarName].orEmpty()

            override fun validateHygiene() {}
        }

    private data class DowncallShape(
        val returnLayout: String,
        val paramLayouts: List<String>,
        val capturesErrno: Boolean,
        val firstVariadicArg: Int?,
    )

    private companion object {
        const val MIN_PLATFORM_DOWNCALLS = 40
    }
}
