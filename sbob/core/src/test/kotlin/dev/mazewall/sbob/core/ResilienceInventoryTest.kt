package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.HierarchyIndex
import dev.mazewall.sbob.core.internal.JdkRuntimeIndex
import dev.mazewall.sbob.core.internal.ResilienceBytecodeScanner
import dev.mazewall.sbob.core.internal.ResilienceInventoryBuilder
import dev.mazewall.sbob.core.internal.RtaCallGraphEngine
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.Annotation
import java.lang.classfile.AnnotationElement
import java.lang.classfile.AnnotationValue
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.RuntimeVisibleAnnotationsAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import java.util.jar.Attributes as JarAttributes

class ResilienceInventoryTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `resilience inventory rejects policyEligibility true`() {
        assertThrows(IllegalArgumentException::class.java) {
            ResilienceInventory(
                policyEligibility = true,
                jarName = "app.jar",
                profileName = "app",
                canonicalContentSha256 = "0".repeat(64),
            )
        }
    }

    @Test
    fun `json roundtrip preserves advisory contract and rejects unknown keys or policyEligibility true`() {
        val inv =
            ResilienceInventory(
                jarName = "demo.jar",
                profileName = "demo",
                canonicalContentSha256 = "a".repeat(64),
                proxyMode = ProxyModeHint.JDK_INTERFACE,
                resourceSites =
                    listOf(
                        ResourceSite(
                            id = ResilienceInventory.computeSiteId("RES", "A#m()V", "B#open()V", 4),
                            tier = SinkSiteTier.APPLICATION,
                            callerMethod = "A#m()V",
                            calleeMethod = "B#open()V",
                            bytecodeIndex = 4,
                            lineNumber = 12,
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            closeHygiene = CloseHygieneHint.TRY_WITH_RESOURCES_OR_LOCAL_CLOSE,
                        ),
                    ),
                transactionBoundaries =
                    listOf(
                        TransactionBoundary(
                            id = ResilienceInventory.computeSiteId("TX", "A#tx()V", TransactionKind.DECLARATIVE_SPRING.name, 0),
                            tier = SinkSiteTier.APPLICATION,
                            method = "A#tx()V",
                            kind = TransactionKind.DECLARATIVE_SPRING,
                            readOnly = true,
                            propagation = "REQUIRED",
                            riskTags = listOf(TransactionRiskTag.READ_ONLY_WITH_WRITE_SINK),
                            propagatedEffects = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                        ),
                    ),
                concurrencySites =
                    listOf(
                        ConcurrencySite(
                            id = ResilienceInventory.computeSiteId("CONC", "A#run()V", "java/lang/Thread#start()V", 8),
                            tier = SinkSiteTier.APPLICATION,
                            callerMethod = "A#run()V",
                            calleeMethod = "java/lang/Thread#start()V",
                            bytecodeIndex = 8,
                            kind = ConcurrencyKind.RAW_THREAD,
                            hygieneTags = listOf(ConcurrencyHygieneTag.DIRECT_THREAD_SPAWN),
                        ),
                    ),
                libraryInternalCountsByJar = mapOf("lib-a.jar" to 3),
                blindSpots = listOf("dynamic proxy"),
            )
        assertFalse(inv.policyEligibility)
        val json = inv.toJson()
        val decoded = ResilienceInventory.fromJson(json)
        assertEquals(inv, decoded)
        assertTrue(inv.toText().contains("policyEligibility=false"))
        assertTrue(inv.toText().contains("READ_ONLY_WITH_WRITE_SINK"))

        assertThrows(IllegalArgumentException::class.java) {
            ResilienceInventory.fromJson(json.replace("\"policyEligibility\": false", "\"policyEligibility\": true"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            ResilienceInventory.fromJson(json.replace("\"jarName\":", "\"unexpectedKey\": 1,\n    \"jarName\":"))
        }
    }

    @Test
    fun `architecture invariant - policy emitter files never reference resilience types`() {
        val coreMain = Path.of("src/main/kotlin/dev/mazewall/sbob/core")
        val policyFiles =
            listOf(
                coreMain.resolve("internal/RuntimeProfileProjector.kt"),
                coreMain.resolve("internal/CapabilityProjector.kt"),
                coreMain.resolve("internal/AdmissionDraftSynthesizer.kt"),
                coreMain.resolve("JarSealer.kt"),
                coreMain.resolve("ClasspathDirSealer.kt"),
            ).filter { Files.exists(it) }
        assertTrue(policyFiles.isNotEmpty(), "Expected policy emitter files to exist")
        val forbidden = listOf("ResilienceInventory", "SbobResilienceAdapter", "ResilienceBytecodeScanner", "ResilienceInventoryBuilder")
        for (file in policyFiles) {
            val text = Files.readString(file)
            for (token in forbidden) {
                assertFalse(text.contains(token), "Policy file $file must not reference $token")
            }
        }
    }

    @Test
    fun `scans declarative tx, bypass tags, self-invocation, programmatic tx, concurrency, and close hygiene`() {
        val jarPath = tempDir.resolve("resilience-sample.jar")
        val classes = buildSampleResilienceClasses("com/acme/ResilienceApp", "com/acme/AppTx", "com/acme/TxContract")
        writeJar(jarPath, "com.acme.ResilienceApp", classes)

        val universe = FatJarUniverse.open(jarPath, PackagingLayout.FAT_JAR)
        val inventory = SbobGenerator.resilienceInventory(universe)

        assertFalse(inventory.policyEligibility)
        assertEquals(1, inventory.schemaVersion)
        assertTrue(inventory.blindSpots.isNotEmpty())

        val outerTx = inventory.transactionBoundaries.firstOrNull { it.method.contains("#outerTx(") }
        assertNotNull(outerTx)
        assertTrue(TransactionRiskTag.POTENTIAL_PROXY_BYPASS_SELF_INVOCATION in outerTx!!.riskTags)
        assertTrue(TransactionRiskTag.NESTED_REQUIRES_NEW_IN_TX in outerTx.riskTags)
        assertEquals(false, outerTx.sameEffectiveAttributes)
        assertTrue(outerTx.selfInvocationTargets.any { it.contains("innerRequiresNew") })
        assertFalse(outerTx.selfInvocationTargets.any { it.contains("privateTx") })

        val inheritedTx = inventory.transactionBoundaries.firstOrNull { it.method.contains("#inheritedTx(") }
        assertNotNull(inheritedTx)
        assertEquals(TransactionKind.DECLARATIVE_JAKARTA, inheritedTx!!.kind)

        val metaTx = inventory.transactionBoundaries.firstOrNull { it.method.contains("#metaReadOnlyTx(") }
        assertNotNull(metaTx)
        assertTrue(metaTx!!.readOnly)
        assertTrue(TransactionRiskTag.DISK_IO_IN_TX in metaTx.riskTags)
        assertTrue(TransactionRiskTag.READ_ONLY_WITH_WRITE_SINK in metaTx.riskTags)

        val privateTx = inventory.transactionBoundaries.firstOrNull { it.method.contains("#privateTx(") }
        assertNotNull(privateTx)
        assertTrue(TransactionRiskTag.POTENTIAL_PROXY_BYPASS_PRIVATE_OR_FINAL in privateTx!!.riskTags)

        val packageTx = inventory.transactionBoundaries.firstOrNull { it.method.contains("#packageTx(") }
        assertNotNull(packageTx)
        assertTrue(TransactionRiskTag.POTENTIAL_PROXY_BYPASS_NON_PUBLIC in packageTx!!.riskTags)

        val manualJdbc = inventory.transactionBoundaries.firstOrNull { it.method.contains("#manualJdbc(") }
        assertNotNull(manualJdbc)
        assertEquals(TransactionKind.PROGRAMMATIC_JDBC_MANUAL, manualJdbc!!.kind)

        val concKinds = inventory.concurrencySites.map { it.kind }.toSet()
        assertTrue(ConcurrencyKind.SPRING_ASYNC in concKinds)
        assertTrue(ConcurrencyKind.SCHEDULED_TASK in concKinds)
        assertTrue(ConcurrencyKind.RAW_THREAD in concKinds)
        assertTrue(ConcurrencyKind.EXECUTOR_FACTORY in concKinds)
        assertTrue(ConcurrencyKind.THREAD_BUILDER_VIRTUAL in concKinds)
        assertTrue(
            inventory.concurrencySites
                .first { it.kind == ConcurrencyKind.EXECUTOR_FACTORY }
                .hygieneTags
                .contains(ConcurrencyHygieneTag.UNBOUNDED_EXECUTOR),
        )

        val noClose = inventory.resourceSites.firstOrNull { it.callerMethod.contains("#openFileNoClose(") }
        assertEquals(CloseHygieneHint.NO_LOCAL_CLOSE_FOUND, noClose?.closeHygiene)
        val localClose = inventory.resourceSites.firstOrNull { it.callerMethod.contains("#openFileAndClose(") }
        assertEquals(CloseHygieneHint.TRY_WITH_RESOURCES_OR_LOCAL_CLOSE, localClose?.closeHygiene)
        val returned = inventory.resourceSites.firstOrNull { it.callerMethod.contains("#openFileAndReturn(") }
        assertEquals(CloseHygieneHint.RETURNED_TO_CALLER, returned?.closeHygiene)
    }

    private fun buildSampleResilienceClasses(
        appClass: String,
        customTxAnn: String,
        iface: String,
    ): Map<String, ByteArray> {
        val springTxDesc = "Lorg/springframework/transaction/annotation/Transactional;"
        val customTxBytes =
            ClassFile.of().build(ClassDesc.ofInternalName(customTxAnn)) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT or ClassFile.ACC_ANNOTATION)
                cb.with(
                    RuntimeVisibleAnnotationsAttribute.of(
                        Annotation.of(
                            ClassDesc.ofDescriptor(springTxDesc),
                            AnnotationElement.of("readOnly", AnnotationValue.ofBoolean(true)),
                        ),
                    ),
                )
            }
        val ifaceBytes =
            ClassFile.of().build(ClassDesc.ofInternalName(iface)) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT)
                cb.withMethod(
                    "inheritedTx",
                    MethodTypeDesc.of(ConstantDescs.CD_void),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_ABSTRACT,
                ) { mb ->
                    mb.with(
                        RuntimeVisibleAnnotationsAttribute.of(
                            Annotation.of(ClassDesc.ofDescriptor("Ljakarta/transaction/Transactional;")),
                        ),
                    )
                }
            }
        val appBytes = buildSampleAppBytes(appClass, customTxAnn, iface, springTxDesc)
        return mapOf(
            "$appClass.class" to appBytes,
            "$customTxAnn.class" to customTxBytes,
            "$iface.class" to ifaceBytes,
        )
    }

    private fun buildSampleAppBytes(
        appClass: String,
        customTxAnn: String,
        iface: String,
        springTxDesc: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(appClass)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withInterfaceSymbols(ClassDesc.ofInternalName(iface))
            cb.withMethodBody("<init>", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ConstantDescs.CD_Object, "<init>", MethodTypeDesc.of(ConstantDescs.CD_void))
                code.return_()
            }
            emitMainMethod(cb, appClass)
            emitTxMethods(cb, appClass, customTxAnn, springTxDesc)
            emitConcurrencyAndResourceMethods(cb)
        }

    private fun emitMainMethod(
        cb: java.lang.classfile.ClassBuilder,
        appClass: String,
    ) {
        cb.withMethodBody(
            "main",
            MethodTypeDesc.of(ConstantDescs.CD_void, ClassDesc.ofDescriptor("[Ljava/lang/String;")),
            ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
        ) { code ->
            code.new_(ClassDesc.ofInternalName(appClass))
            code.dup()
            code.invokespecial(ClassDesc.ofInternalName(appClass), "<init>", MethodTypeDesc.of(ConstantDescs.CD_void))
            code.astore(1)
            val voidMethods =
                listOf("outerTx", "inheritedTx", "metaReadOnlyTx", "privateTx", "packageTx", "spawnStuff", "openFileNoClose", "openFileAndClose")
            for (m in voidMethods) {
                code.aload(1)
                code.invokevirtual(ClassDesc.ofInternalName(appClass), m, MethodTypeDesc.of(ConstantDescs.CD_void))
            }
            code.aload(1)
            code.aconst_null()
            code.invokevirtual(ClassDesc.ofInternalName(appClass), "manualJdbc", MethodTypeDesc.of(ConstantDescs.CD_void, ClassDesc.of("java.sql.Connection")))
            code.aload(1)
            code.invokevirtual(ClassDesc.ofInternalName(appClass), "openFileAndReturn", MethodTypeDesc.of(ClassDesc.of("java.io.InputStream")))
            code.pop()
            code.return_()
        }
    }

    private fun emitTxMethods(
        cb: java.lang.classfile.ClassBuilder,
        appClass: String,
        customTxAnn: String,
        springTxDesc: String,
    ) {
        cb.withMethod("outerTx", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { mb ->
            mb.with(RuntimeVisibleAnnotationsAttribute.of(Annotation.of(ClassDesc.ofDescriptor(springTxDesc))))
            mb.withCode { code ->
                code.aload(0)
                code.invokevirtual(ClassDesc.ofInternalName(appClass), "innerRequiresNew", MethodTypeDesc.of(ConstantDescs.CD_void))
                code.aload(0)
                code.invokespecial(ClassDesc.ofInternalName(appClass), "privateTx", MethodTypeDesc.of(ConstantDescs.CD_void))
                code.return_()
            }
        }
        cb.withMethod("innerRequiresNew", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { mb ->
            mb.with(
                RuntimeVisibleAnnotationsAttribute.of(
                    Annotation.of(
                        ClassDesc.ofDescriptor(springTxDesc),
                        AnnotationElement.of(
                            "propagation",
                            AnnotationValue.ofEnum(ClassDesc.of("org.springframework.transaction.annotation.Propagation"), "REQUIRES_NEW"),
                        ),
                    ),
                ),
            )
            mb.withCode { code -> code.return_() }
        }
        cb.withMethod("inheritedTx", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { mb ->
            mb.withCode { code -> code.return_() }
        }
        cb.withMethod("metaReadOnlyTx", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { mb ->
            mb.with(RuntimeVisibleAnnotationsAttribute.of(Annotation.of(ClassDesc.ofInternalName(customTxAnn))))
            mb.withCode { code ->
                code.aload(0)
                code.invokevirtual(ClassDesc.ofInternalName(appClass), "writeFile", MethodTypeDesc.of(ConstantDescs.CD_void))
                code.return_()
            }
        }
        cb.withMethod("privateTx", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PRIVATE) { mb ->
            mb.with(RuntimeVisibleAnnotationsAttribute.of(Annotation.of(ClassDesc.ofDescriptor(springTxDesc))))
            mb.withCode { code -> code.return_() }
        }
        cb.withMethod("packageTx", MethodTypeDesc.of(ConstantDescs.CD_void), 0) { mb ->
            mb.with(RuntimeVisibleAnnotationsAttribute.of(Annotation.of(ClassDesc.ofDescriptor(springTxDesc))))
            mb.withCode { code -> code.return_() }
        }
        cb.withMethodBody(
            "manualJdbc",
            MethodTypeDesc.of(ConstantDescs.CD_void, ClassDesc.of("java.sql.Connection")),
            ClassFile.ACC_PUBLIC,
        ) { code ->
            code.aload(1)
            code.iconst_0()
            code.invokeinterface(ClassDesc.of("java.sql.Connection"), "setAutoCommit", MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_boolean))
            code.return_()
        }
    }

    private fun emitConcurrencyAndResourceMethods(cb: java.lang.classfile.ClassBuilder) {
        cb.withMethodBody("writeFile", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { code ->
            code.new_(ClassDesc.of("java.io.FileOutputStream"))
            code.dup()
            code.ldc(code.constantPool().stringEntry("/tmp/x"))
            code.invokespecial(ClassDesc.of("java.io.FileOutputStream"), "<init>", MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String))
            code.invokevirtual(ClassDesc.of("java.io.FileOutputStream"), "close", MethodTypeDesc.of(ConstantDescs.CD_void))
            code.return_()
        }
        cb.withMethod("spawnStuff", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { mb ->
            mb.with(
                RuntimeVisibleAnnotationsAttribute.of(
                    Annotation.of(ClassDesc.ofDescriptor("Lorg/springframework/scheduling/annotation/Async;")),
                    Annotation.of(ClassDesc.ofDescriptor("Lorg/springframework/scheduling/annotation/Scheduled;")),
                ),
            )
            mb.withCode { code ->
                code.new_(ClassDesc.of("java.lang.Thread"))
                code.dup()
                code.invokespecial(ClassDesc.of("java.lang.Thread"), "<init>", MethodTypeDesc.of(ConstantDescs.CD_void))
                code.invokevirtual(ClassDesc.of("java.lang.Thread"), "start", MethodTypeDesc.of(ConstantDescs.CD_void))
                code.invokestatic(
                    ClassDesc.of("java.util.concurrent.Executors"),
                    "newCachedThreadPool",
                    MethodTypeDesc.of(ClassDesc.of("java.util.concurrent.ExecutorService")),
                )
                code.pop()
                code.invokestatic(
                    ClassDesc.of("java.lang.Thread"),
                    "ofVirtual",
                    MethodTypeDesc.of(ClassDesc.of("java.lang.Thread\$Builder\$OfVirtual")),
                )
                code.pop()
                code.return_()
            }
        }
        cb.withMethodBody("openFileNoClose", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { code ->
            code.new_(ClassDesc.of("java.io.FileInputStream"))
            code.dup()
            code.ldc(code.constantPool().stringEntry("/tmp/in"))
            code.invokespecial(ClassDesc.of("java.io.FileInputStream"), "<init>", MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String))
            code.pop()
            code.return_()
        }
        cb.withMethodBody("openFileAndClose", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { code ->
            code.new_(ClassDesc.of("java.io.FileInputStream"))
            code.dup()
            code.ldc(code.constantPool().stringEntry("/tmp/in"))
            code.invokespecial(ClassDesc.of("java.io.FileInputStream"), "<init>", MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String))
            code.invokevirtual(ClassDesc.of("java.io.FileInputStream"), "close", MethodTypeDesc.of(ConstantDescs.CD_void))
            code.return_()
        }
        cb.withMethodBody(
            "openFileAndReturn",
            MethodTypeDesc.of(ClassDesc.of("java.io.InputStream")),
            ClassFile.ACC_PUBLIC,
        ) { code ->
            code.new_(ClassDesc.of("java.io.FileInputStream"))
            code.dup()
            code.ldc(code.constantPool().stringEntry("/tmp/in"))
            code.invokespecial(ClassDesc.of("java.io.FileInputStream"), "<init>", MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String))
            code.areturn()
        }
    }

    @Test
    fun `rolls up LIBRARY_INTERNAL sites per JAR without polluting primary lists`() {
        val scanner = ResilienceBytecodeScanner()
        val libSig = MethodSignature("org/example/LibHelper", "spawn", "()V")
        scanner.concurrencySites.add(
            ResilienceBytecodeScanner.RawConcurrency(
                caller = libSig,
                callee = "java/lang/Thread#start()V",
                bytecodeIndex = 3,
                lineNumber = null,
                kind = ConcurrencyKind.RAW_THREAD,
                hygieneTags = setOf(ConcurrencyHygieneTag.DIRECT_THREAD_SPAWN),
            ),
        )
        val snapshot =
            SnapshotUniverse(
                identity =
                    UniverseIdentity(
                        runtimeKind = RuntimeKind.HOTSPOT_AOT,
                        packagingLayout = PackagingLayout.FAT_JAR,
                        jarName = "app.jar",
                        mainAttributes = emptyMap(),
                        canonicalContentSha256 = "b".repeat(64),
                        unsealedArchiveSha256 = "b".repeat(64),
                        isSignedOuterJar = false,
                    ),
                index =
                    UniverseIndex(
                        appClassNames = setOf("com/acme/Main"),
                        libraryClassNames = setOf("org/example/LibHelper"),
                        loaderClassNames = emptySet(),
                        classBytesByName = emptyMap(),
                        resourcesByPath = emptyMap(),
                        nativeLibraryEntries = emptyList(),
                        libraryJarNames = setOf("helper-lib-1.0.jar"),
                        classToLibraryJar = mapOf("org/example/LibHelper" to "helper-lib-1.0.jar"),
                    ),
            )
        JdkRuntimeIndex.open(null).use { jdkIndex ->
            val hierarchy = HierarchyIndex(snapshot, jdkIndex)
            val outcome =
                RtaCallGraphEngine.AnalysisOutcome(
                    callGraph =
                        RtaCallGraphEngine.RtaCallGraphView(
                            reachableClasses = snapshot.allClassNames,
                            phaseAMethods = setOf(libSig),
                            phaseBMethods = emptySet(),
                            callEdges = emptyMap(),
                            instantiatedTypes = emptySet(),
                            dynamicProxyTuples = emptySet(),
                            lambdaHostClasses = emptySet(),
                            phase0PreInitClasses = emptySet(),
                            methodEffectsMap = emptyMap(),
                            witnessParents = emptyMap(),
                        ),
                    phaseAEffects = emptySet(),
                    phaseBEffects = emptySet(),
                    escapeFindings = emptyList(),
                    classHierarchy = hierarchy,
                )
            val inv =
                ResilienceInventoryBuilder.build(
                    universe = snapshot,
                    profileName = "app",
                    canonicalContentSha256 = "b".repeat(64),
                    outcome = outcome,
                    scanner = scanner,
                )
            assertTrue(inv.concurrencySites.isEmpty())
            assertEquals(1, inv.libraryInternalCountsByJar["helper-lib-1.0.jar"])
            assertNull(inv.libraryInternalCountsByJar["other.jar"])
        }
    }

    @Test
    fun `resilienceInventory allows legacy Java 8 library JAR without Main-Class and records unbound reflection as blindSpot`() {
        val jarPath = tempDir.resolve("legacy-lib.jar")
        val rawBytes =
            ClassFile.of().build(ClassDesc.ofInternalName("org/example/LegacyLib")) { cb ->
                cb.withVersion(52, 0) // Java 8 classfile major
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody("<init>", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { code ->
                    code.aload(0)
                    code.invokespecial(ConstantDescs.CD_Object, "<init>", MethodTypeDesc.of(ConstantDescs.CD_void))
                    code.return_()
                }
                cb.withMethodBody(
                    "loadDynamic",
                    MethodTypeDesc.of(ClassDesc.of("java.lang.Class"), ConstantDescs.CD_String),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { code ->
                    code.aload(0)
                    code.invokestatic(
                        ClassDesc.of("java.lang.Class"),
                        "forName",
                        MethodTypeDesc.of(ClassDesc.of("java.lang.Class"), ConstantDescs.CD_String),
                    )
                    code.areturn()
                }
            }
        val manifest = Manifest()
        manifest.mainAttributes[JarAttributes.Name.MANIFEST_VERSION] = "1.0"
        JarOutputStream(Files.newOutputStream(jarPath), manifest).use { jos ->
            jos.putNextEntry(JarEntry("org/example/LegacyLib.class"))
            jos.write(rawBytes)
            jos.closeEntry()
        }

        val universe = FatJarUniverse.open(jarPath, PackagingLayout.FAT_JAR)
        // Strict analyze() must STILL fail closed on legacy library JAR without Main-Class!
        assertThrows(dev.mazewall.sbob.schema.SbobFailureException::class.java) {
            SbobGenerator.analyze(universe)
        }

        val inv = SbobGenerator.resilienceInventory(universe)
        assertFalse(inv.policyEligibility)
        assertTrue(inv.blindSpots.any { "legacy classfile major" in it && "52" in it })
        assertTrue(inv.blindSpots.any { "No Main-Class or --entry-class" in it })
        assertTrue(inv.blindSpots.any { "Unbound reflection or escape" in it })
    }

    @Test
    fun `Executors factory accepting ThreadFactory does not emit NAMED_THREAD_FACTORY_MISSING`() {
        val jarPath = tempDir.resolve("thread-factory.jar")
        val appBytes =
            ClassFile.of().build(ClassDesc.ofInternalName("com/acme/NamedPoolApp")) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody(
                    "main",
                    MethodTypeDesc.of(ConstantDescs.CD_void, ClassDesc.ofDescriptor("[Ljava/lang/String;")),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { code ->
                    code.iconst_2()
                    code.aconst_null()
                    code.invokestatic(
                        ClassDesc.of("java.util.concurrent.Executors"),
                        "newFixedThreadPool",
                        MethodTypeDesc.of(
                            ClassDesc.of("java.util.concurrent.ExecutorService"),
                            ConstantDescs.CD_int,
                            ClassDesc.of("java.util.concurrent.ThreadFactory"),
                        ),
                    )
                    code.pop()
                    code.iconst_2()
                    code.invokestatic(
                        ClassDesc.of("java.util.concurrent.Executors"),
                        "newFixedThreadPool",
                        MethodTypeDesc.of(
                            ClassDesc.of("java.util.concurrent.ExecutorService"),
                            ConstantDescs.CD_int,
                        ),
                    )
                    code.pop()
                    code.return_()
                }
            }
        writeJar(jarPath, "com.acme.NamedPoolApp", mapOf("com/acme/NamedPoolApp.class" to appBytes))

        val inv = SbobGenerator.resilienceInventory(FatJarUniverse.open(jarPath, PackagingLayout.FAT_JAR))
        val withFactory = inv.concurrencySites.single { it.calleeMethod.contains("ThreadFactory") }
        val withoutFactory = inv.concurrencySites.single { !it.calleeMethod.contains("ThreadFactory") }
        assertTrue(ConcurrencyHygieneTag.UNBOUNDED_QUEUE in withFactory.hygieneTags)
        assertFalse(ConcurrencyHygieneTag.NAMED_THREAD_FACTORY_MISSING in withFactory.hygieneTags)
        assertTrue(ConcurrencyHygieneTag.NAMED_THREAD_FACTORY_MISSING in withoutFactory.hygieneTags)
    }

    @Test
    fun `resilienceInventory downgrades unmodeled ACC_NATIVE method to blindSpot while analyze still fails with exit 15`() {
        val jarPath = tempDir.resolve("native-sample.jar")
        val appBytes =
            ClassFile.of().build(ClassDesc.ofInternalName("com/acme/NativeApp")) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody(
                    "main",
                    MethodTypeDesc.of(ConstantDescs.CD_void, ClassDesc.ofDescriptor("[Ljava/lang/String;")),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { code ->
                    code.invokestatic(
                        ClassDesc.ofInternalName("com/acme/NativeApp"),
                        "mysteryNative",
                        MethodTypeDesc.of(ConstantDescs.CD_void),
                    )
                    code.return_()
                }
                cb.withMethod(
                    "mysteryNative",
                    MethodTypeDesc.of(ConstantDescs.CD_void),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC or ClassFile.ACC_NATIVE,
                ) {}
            }
        writeJar(jarPath, "com.acme.NativeApp", mapOf("com/acme/NativeApp.class" to appBytes))

        val universe = FatJarUniverse.open(jarPath, PackagingLayout.FAT_JAR)
        val analyzeEx =
            assertThrows(dev.mazewall.sbob.schema.SbobFailureException::class.java) {
                SbobGenerator.analyze(universe)
            }
        assertEquals(dev.mazewall.sbob.schema.ExitCode.ERR_UNMODELED_NATIVE_METHOD, analyzeEx.exitCode)

        val inv = SbobGenerator.resilienceInventory(universe)
        assertFalse(inv.policyEligibility)
        assertTrue(
            inv.blindSpots.any { it.contains("UNMODELED_NATIVE_METHOD: com/acme/NativeApp#mysteryNative()V") },
            "Expected UNMODELED_NATIVE_METHOD blindSpot, got: ${inv.blindSpots}",
        )
    }

    @Test
    fun `non-transactional method calling this innerTx records POTENTIAL_PROXY_BYPASS_SELF_INVOCATION`() {
        val jarPath = tempDir.resolve("self-invoke-non-tx.jar")
        val appClass = "com/acme/SelfInvokeApp"
        val springTxDesc = "Lorg/springframework/transaction/annotation/Transactional;"
        val appBytes =
            ClassFile.of().build(ClassDesc.ofInternalName(appClass)) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody("<init>", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { code ->
                    code.aload(0)
                    code.invokespecial(ConstantDescs.CD_Object, "<init>", MethodTypeDesc.of(ConstantDescs.CD_void))
                    code.return_()
                }
                cb.withMethodBody(
                    "main",
                    MethodTypeDesc.of(ConstantDescs.CD_void, ClassDesc.ofDescriptor("[Ljava/lang/String;")),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { code ->
                    code.new_(ClassDesc.ofInternalName(appClass))
                    code.dup()
                    code.invokespecial(ClassDesc.ofInternalName(appClass), "<init>", MethodTypeDesc.of(ConstantDescs.CD_void))
                    code.invokevirtual(ClassDesc.ofInternalName(appClass), "nonTxCaller", MethodTypeDesc.of(ConstantDescs.CD_void))
                    code.return_()
                }
                cb.withMethodBody("nonTxCaller", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { code ->
                    code.aload(0)
                    code.invokevirtual(ClassDesc.ofInternalName(appClass), "innerTx", MethodTypeDesc.of(ConstantDescs.CD_void))
                    code.return_()
                }
                cb.withMethod("innerTx", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { mb ->
                    mb.with(RuntimeVisibleAnnotationsAttribute.of(Annotation.of(ClassDesc.ofDescriptor(springTxDesc))))
                    mb.withCode { code -> code.return_() }
                }
            }
        writeJar(jarPath, "com.acme.SelfInvokeApp", mapOf("$appClass.class" to appBytes))

        val inventory = SbobGenerator.resilienceInventory(FatJarUniverse.open(jarPath, PackagingLayout.FAT_JAR))
        val callerTx = inventory.transactionBoundaries.firstOrNull { it.method.contains("#nonTxCaller(") }
        assertNotNull(callerTx, "Expected non-transactional caller to be reported for self-invocation bypass")
        assertTrue(TransactionRiskTag.POTENTIAL_PROXY_BYPASS_SELF_INVOCATION in callerTx!!.riskTags)
        assertEquals(TransactionKind.DECLARATIVE_SPRING, callerTx.kind)
        assertEquals(false, callerTx.sameEffectiveAttributes)
        assertTrue(callerTx.selfInvocationTargets.any { it.contains("#innerTx(") })
    }

    private fun writeJar(
        path: Path,
        mainClass: String,
        classes: Map<String, ByteArray>,
    ) {
        val manifest = Manifest()
        manifest.mainAttributes[JarAttributes.Name.MANIFEST_VERSION] = "1.0"
        manifest.mainAttributes[JarAttributes.Name.MAIN_CLASS] = mainClass
        JarOutputStream(Files.newOutputStream(path), manifest).use { jos ->
            for ((entryName, bytes) in classes) {
                jos.putNextEntry(JarEntry(entryName))
                jos.write(bytes)
                jos.closeEntry()
            }
        }
    }
}
