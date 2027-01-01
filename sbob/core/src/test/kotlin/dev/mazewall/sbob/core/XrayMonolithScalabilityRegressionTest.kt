package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.EnvAndRuntimeContractScanner
import dev.mazewall.sbob.core.internal.HierarchyIndex
import dev.mazewall.sbob.core.internal.JdkRuntimeIndex
import dev.mazewall.sbob.core.internal.RtaCallGraphEngine
import dev.mazewall.sbob.core.internal.XrayArtifactLoader
import dev.mazewall.sbob.core.internal.XrayDuplicateClassChecker
import dev.mazewall.sbob.core.internal.XrayParallelRunner
import dev.mazewall.sbob.core.internal.XrayUrlSinkClassifier
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.MethodHandleDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Files
import java.nio.file.Path
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class XrayMonolithScalabilityRegressionTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `aggregate inline class byte budget spills later jars to DiskBackedClassByteMap`() {
        val jar1 = writeJar("a.jar", mapOf("com/ex/A.class" to buildPlainClass("com/ex/A", "a")))
        val jar2 = writeJar("b.jar", mapOf("com/ex/B.class" to buildPlainClass("com/ex/B", "b")))
        val jar3 = writeJar("c.jar", mapOf("com/ex/C.class" to buildPlainClass("com/ex/C", "c")))
        val singleSize = Files.size(jar1).coerceAtLeast(1L)
        val rawClassSize = buildPlainClass("com/ex/A", "a").size.toLong()
        assertTrue(singleSize > 0L && rawClassSize > 0L)

        val tightened =
            XrayArtifactLoader.loadFromPaths(
                files = listOf(jar1, jar2, jar3),
                subjectName = "agg-spill",
                hostJdkFeature = 25,
                budgets = XrayArtifactLoader.LoaderBudgets(maxAggregateInlineClassBytes = rawClassSize + 10L),
            )
        val defaultLoaded =
            XrayArtifactLoader.loadFromPaths(
                files = listOf(jar1, jar2, jar3),
                subjectName = "agg-spill",
                hostJdkFeature = 25,
            )

        assertEquals(3, tightened.units.size)
        val tightenedReused =
            tightened.units.map { unit ->
                val cls = unit.universe.allClassNames.first()
                unit.universe.findClassBytes(cls) === unit.universe.findClassBytes(cls)
            }
        val defaultReused =
            defaultLoaded.units.map { unit ->
                val cls = unit.universe.allClassNames.first()
                unit.universe.findClassBytes(cls) === unit.universe.findClassBytes(cls)
            }
        assertEquals(listOf(true, false, false), tightenedReused)
        assertEquals(listOf(true, true, true), defaultReused)

        val tightenedJson = DependencyXrayScanner.scanFiles(listOf(jar1, jar2, jar3), "agg-spill").toJson()
        assertTrue(tightenedJson.contains("com/ex/A") || tightenedJson.contains("a.jar"))
        assertTrue(tightened.units.all { it.universe.findClassBytes(it.universe.allClassNames.first()) != null })
    }

    @Test
    fun `XrayDuplicateClassChecker skips unique classes ignores identical duplicates and flags divergent copies`() {
        val uniqueOnly =
            listOf(
                unitFor("jar:u1", mapOf("com/u/One" to buildPlainClass("com/u/One", "one"))),
                unitFor("jar:u2", mapOf("com/u/Two" to buildPlainClass("com/u/Two", "two"))),
            )
        val uniqueResult = XrayDuplicateClassChecker.check(uniqueOnly, pinnedTarget = null)
        assertNull(uniqueResult.gap)
        assertTrue(uniqueResult.collidingUnitIds.isEmpty())

        val sharedBytes = buildPlainClass("com/dup/Same", "same")
        val identical =
            listOf(
                unitFor("jar:i1", mapOf("com/dup/Same" to sharedBytes)),
                unitFor("jar:i2", mapOf("com/dup/Same" to sharedBytes.copyOf())),
            )
        val identicalResult = XrayDuplicateClassChecker.check(identical, pinnedTarget = null)
        assertNull(identicalResult.gap)
        assertTrue(identicalResult.collidingUnitIds.isEmpty())

        val divA = buildPlainClass("com/dup/Diff", "v1")
        val divB = buildPlainClass("com/dup/Diff", "v2")
        val divergent =
            listOf(
                unitFor("jar:d1", mapOf("com/dup/Diff" to divA, "com/only/A" to buildPlainClass("com/only/A", "a"))),
                unitFor("jar:d2", mapOf("com/dup/Diff" to divB, "com/only/B" to buildPlainClass("com/only/B", "b"))),
            )
        val divResult = XrayDuplicateClassChecker.check(divergent, pinnedTarget = null)
        val gap = checkNotNull(divResult.gap)
        assertEquals(setOf("jar:d1", "jar:d2"), divResult.collidingUnitIds)
        assertEquals(1, gap.sampleWitnesses.size)
        val sampleWitness = gap.sampleWitnesses.single()
        assertTrue(sampleWitness.startsWith("com/dup/Diff: jar:d1("))
    }

    @Test
    fun `XrayUrlSinkClassifier preserves verdicts with filtered callEdges and short-circuits clean graphs`() {
        JdkRuntimeIndex.open(null).use { jdkIndex ->
            val classes = HashMap<String, ByteArray>()
            val urlOwner = "com/url/Remote"
            val noiseOwner = "com/url/Noise"
            classes[urlOwner] = buildUrlChainClass(urlOwner)
            classes[noiseOwner] = buildNoiseClass(noiseOwner, count = 200)
            val universe =
                SnapshotUniverse(
                    UniverseIdentity(RuntimeKind.HOTSPOT_AOT, PackagingLayout.FAT_JAR, "url.jar", emptyMap(), "0".repeat(64), "0".repeat(64), false),
                    UniverseIndex(classes.keys.toSortedSet(), emptySet(), emptySet(), classes, emptyMap(), emptyList()),
                )
            val hierarchy = HierarchyIndex(universe, jdkIndex)
            val edgeFilter = XrayUrlSinkClassifier.createUrlPropagationEdgeFilter(hierarchy)

            val unfiltered =
                RtaCallGraphEngine.analyzeSinglePassRaw(
                    universe = universe,
                    jdkIndex = jdkIndex,
                    hierarchy = hierarchy,
                    recordGraphDetails = true,
                    sortVisitedMethods = false,
                )
            val filtered =
                RtaCallGraphEngine.analyzeSinglePassRaw(
                    universe = universe,
                    jdkIndex = jdkIndex,
                    hierarchy = hierarchy,
                    recordGraphDetails = true,
                    sortVisitedMethods = false,
                    callEdgeCalleeFilter = edgeFilter,
                )

            val filteredEdgeCount =
                filtered.callGraph.callEdges.values
                    .sumOf { it.size }
            val unfilteredEdgeCount =
                unfiltered.callGraph.callEdges.values
                    .sumOf { it.size }
            assertTrue(filteredEdgeCount < unfilteredEdgeCount)

            val unfilteredCtx = XrayUrlSinkClassifier.buildSliceContext(unfiltered.callGraph.phaseAMethods, unfiltered.callGraph.callEdges, hierarchy)
            val filteredCtx = XrayUrlSinkClassifier.buildSliceContext(filtered.callGraph.phaseAMethods, filtered.callGraph.callEdges, hierarchy)
            val callerSig = MethodSignature(urlOwner, "openFromRemote", "()Ljava/io/InputStream;")
            assertEquals(
                XrayUrlSinkClassifier.UrlSinkVerdict.KEEP_NET_CONNECT,
                unfilteredCtx.classifyCaller(callerSig, isCondy = false),
            )
            assertEquals(
                unfilteredCtx.classifyCaller(callerSig, isCondy = false),
                filteredCtx.classifyCaller(callerSig, isCondy = false),
            )

            // Short-circuit path: pure noise graph with zero direct network evidence.
            val noiseOnlyClasses = mapOf(noiseOwner to buildNoiseClass(noiseOwner, count = 50))
            val noiseUniverse =
                SnapshotUniverse(
                    UniverseIdentity(RuntimeKind.HOTSPOT_AOT, PackagingLayout.FAT_JAR, "noise.jar", emptyMap(), "1".repeat(64), "1".repeat(64), false),
                    UniverseIndex(noiseOnlyClasses.keys.toSortedSet(), emptySet(), emptySet(), noiseOnlyClasses, emptyMap(), emptyList()),
                )
            val noiseHierarchy = HierarchyIndex(noiseUniverse, jdkIndex)
            val noiseOutcome =
                RtaCallGraphEngine.analyzeSinglePassRaw(
                    universe = noiseUniverse,
                    jdkIndex = jdkIndex,
                    hierarchy = noiseHierarchy,
                    recordGraphDetails = true,
                    callEdgeCalleeFilter = XrayUrlSinkClassifier.createUrlPropagationEdgeFilter(noiseHierarchy),
                )
            val noiseCtx = XrayUrlSinkClassifier.buildSliceContext(noiseOutcome.callGraph.phaseAMethods, noiseOutcome.callGraph.callEdges, noiseHierarchy)
            val noiseSig = MethodSignature(noiseOwner, "noise0", "(I)I")
            assertEquals(
                XrayUrlSinkClassifier.UrlSinkVerdict.SUPPRESS_EXTERNAL_URL_PARAM,
                noiseCtx.classifyCaller(noiseSig, isCondy = false),
            )
            assertFalse(edgeFilter(noiseSig))
        }
    }

    @Test
    fun `EnvAndRuntimeContractScanner pre-filter records classfile versions while detecting env sysprop MethodHandle and JEP472`() {
        JdkRuntimeIndex.open(null).use { jdkIndex ->
            val classes =
                mapOf(
                    "com/env/Plain" to buildPlainClass("com/env/Plain", "hello", majorVersion = ClassFile.JAVA_17_VERSION),
                    "com/env/LiteralEnv" to buildLiteralGetenvClass("com/env/LiteralEnv", "MY_LITERAL_ENV"),
                    "com/env/DynamicEnv" to buildDynamicGetenvClass("com/env/DynamicEnv"),
                    "com/env/SysProp" to buildSysPropClass("com/env/SysProp", "my.sys.prop"),
                    "com/env/FullEnv" to buildFullEnvClass("com/env/FullEnv"),
                    "com/env/MhEnv" to buildMethodHandleGetenvClass("com/env/MhEnv"),
                    "com/env/NativeLoad" to buildLoadLibraryClass("com/env/NativeLoad"),
                )
            val universe =
                SnapshotUniverse(
                    UniverseIdentity(RuntimeKind.HOTSPOT_AOT, PackagingLayout.FAT_JAR, "env.jar", emptyMap(), "2".repeat(64), "2".repeat(64), false),
                    UniverseIndex(classes.keys.toSortedSet(), emptySet(), emptySet(), classes, emptyMap(), emptyList()),
                )
            val outcome = RtaCallGraphEngine.analyzeSinglePassRaw(universe, jdkIndex, recordGraphDetails = false, sortVisitedMethods = false)
            val scan = EnvAndRuntimeContractScanner.scan(universe, outcome)

            assertEquals(ClassFile.JAVA_17_VERSION, scan.minClassfileMajor)
            assertTrue(scan.environmentContract.appEnvVars.contains("MY_LITERAL_ENV"))
            assertTrue(scan.environmentContract.hasUnresolvedEnvLookup)
            assertTrue(scan.environmentContract.readsFullEnvironmentMap)
            assertTrue(scan.environmentContract.appSystemProperties.contains("my.sys.prop"))
            assertTrue(scan.environmentReads.any { r -> r.callerMethods.any { it.contains("com/env/MhEnv#mh") } })
            assertTrue(scan.requiresNativeAccess)
        }
    }

    @Test
    fun `XrayParallelRunner schedules heavier weights first and preserves deterministic output order`() {
        data class WeightedItem(
            val id: Int,
            val weight: Long,
        )
        val items =
            listOf(
                WeightedItem(0, 10L),
                WeightedItem(1, 50L),
                WeightedItem(2, 100L),
                WeightedItem(3, 25L),
                WeightedItem(4, 100L),
            )
        val started = Collections.synchronizedList(mutableListOf<Int>())
        val firstBatch = CountDownLatch(2)
        val parallelResult =
            XrayParallelRunner.mapOrdered(items, requestedParallelism = 2, workWeight = { it.weight }) { item ->
                started.add(item.id)
                firstBatch.countDown()
                if (item.id == 2 || item.id == 4) {
                    firstBatch.await(2, TimeUnit.SECONDS)
                }
                "item-${item.id}"
            }
        val serialResult =
            XrayParallelRunner.mapOrdered(items, requestedParallelism = 1, workWeight = { it.weight }) { item ->
                "item-${item.id}"
            }

        assertEquals(serialResult, parallelResult)
        assertEquals(listOf("item-0", "item-1", "item-2", "item-3", "item-4"), parallelResult)
        assertEquals(setOf(2, 4), started.take(2).toSet())
    }

    private fun unitFor(
        id: String,
        classes: Map<String, ByteArray>,
    ): XrayArtifactLoader.LoadedArtifactUnit {
        val index = UniverseIndex(classes.keys.toSortedSet(), emptySet(), emptySet(), classes, emptyMap(), emptyList())
        val identity = UniverseIdentity(RuntimeKind.HOTSPOT_AOT, PackagingLayout.FAT_JAR, "$id.jar", emptyMap(), "0".repeat(64), "0".repeat(64), false)
        return XrayArtifactLoader.LoadedArtifactUnit(
            id = id,
            version = null,
            sha256 = "0".repeat(64),
            location = "$id.jar",
            embeddedCoordinates = emptyList(),
            roles = emptySet(),
            universe = SnapshotUniverse(identity, index),
            isMultiRelease = false,
            applicableMrVersions = emptyList(),
            initialGaps = emptyList(),
        )
    }

    private fun writeJar(
        fileName: String,
        entries: Map<String, ByteArray>,
    ): Path {
        val path = tempDir.resolve(fileName)
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            entries.toSortedMap().forEach { (name, bytes) ->
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        Files.write(path, out.toByteArray())
        return path
    }

    private fun buildPlainClass(
        internalName: String,
        tag: String,
        majorVersion: Int = ClassFile.JAVA_21_VERSION,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(majorVersion, 0)
            cb.withMethodBody("tag", MethodTypeDesc.of(ConstantDescs.CD_String), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.ldc(code.constantPool().stringEntry(tag)).areturn()
            }
        }

    private fun buildUrlChainClass(internalName: String): ByteArray {
        val owner = ClassDesc.ofInternalName(internalName)
        val urlDesc = ClassDesc.of("java.net.URL")
        val uriDesc = ClassDesc.of("java.net.URI")
        val streamDesc = ClassDesc.of("java.io.InputStream")
        return ClassFile.of().build(owner) { cb ->
            cb.withVersion(ClassFile.JAVA_21_VERSION, 0)
            cb.withMethodBody("remoteUrl", MethodTypeDesc.of(urlDesc), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code
                    .ldc(code.constantPool().stringEntry("https://example.com/data"))
                    .invokestatic(uriDesc, "create", MethodTypeDesc.of(uriDesc, ConstantDescs.CD_String))
                    .invokevirtual(uriDesc, "toURL", MethodTypeDesc.of(urlDesc))
                    .areturn()
            }
            cb.withMethodBody("openFromRemote", MethodTypeDesc.of(streamDesc), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code
                    .invokestatic(owner, "remoteUrl", MethodTypeDesc.of(urlDesc))
                    .invokevirtual(urlDesc, "openStream", MethodTypeDesc.of(streamDesc))
                    .areturn()
            }
        }
    }

    private fun buildNoiseClass(
        internalName: String,
        count: Int,
    ): ByteArray {
        val owner = ClassDesc.ofInternalName(internalName)
        val intToInt = MethodTypeDesc.of(ConstantDescs.CD_int, ConstantDescs.CD_int)
        return ClassFile.of().build(owner) { cb ->
            cb.withVersion(ClassFile.JAVA_21_VERSION, 0)
            for (i in 0 until count) {
                cb.withMethodBody("noise$i", intToInt, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    if (i + 1 < count) {
                        code.iload(0).invokestatic(owner, "noise${i + 1}", intToInt).ireturn()
                    } else {
                        code.iload(0).ireturn()
                    }
                }
            }
        }
    }

    private fun buildLiteralGetenvClass(
        internalName: String,
        key: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(ClassFile.JAVA_21_VERSION, 0)
            cb.withMethodBody("read", MethodTypeDesc.of(ConstantDescs.CD_String), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code
                    .ldc(code.constantPool().stringEntry(key))
                    .invokestatic(ClassDesc.of("java.lang.System"), "getenv", MethodTypeDesc.of(ConstantDescs.CD_String, ConstantDescs.CD_String))
                    .areturn()
            }
        }

    private fun buildDynamicGetenvClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(ClassFile.JAVA_21_VERSION, 0)
            cb.withMethodBody(
                "readDyn",
                MethodTypeDesc.of(ConstantDescs.CD_String, ConstantDescs.CD_String),
                ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
            ) { code ->
                code
                    .aload(0)
                    .invokestatic(ClassDesc.of("java.lang.System"), "getenv", MethodTypeDesc.of(ConstantDescs.CD_String, ConstantDescs.CD_String))
                    .areturn()
            }
        }

    private fun buildSysPropClass(
        internalName: String,
        key: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(ClassFile.JAVA_21_VERSION, 0)
            cb.withMethodBody("prop", MethodTypeDesc.of(ConstantDescs.CD_String), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code
                    .ldc(code.constantPool().stringEntry(key))
                    .invokestatic(
                        ClassDesc.of("java.lang.System"),
                        "getProperty",
                        MethodTypeDesc.of(ConstantDescs.CD_String, ConstantDescs.CD_String),
                    ).areturn()
            }
        }

    private fun buildFullEnvClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(ClassFile.JAVA_21_VERSION, 0)
            cb.withMethodBody("all", MethodTypeDesc.of(ClassDesc.of("java.util.Map")), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code
                    .invokestatic(ClassDesc.of("java.lang.System"), "getenv", MethodTypeDesc.of(ClassDesc.of("java.util.Map")))
                    .areturn()
            }
        }

    private fun buildMethodHandleGetenvClass(internalName: String): ByteArray {
        val mhDesc =
            MethodHandleDesc.ofMethod(
                DirectMethodHandleDesc.Kind.STATIC,
                ClassDesc.of("java.lang.System"),
                "getenv",
                MethodTypeDesc.of(ConstantDescs.CD_String, ConstantDescs.CD_String),
            )
        return ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(ClassFile.JAVA_21_VERSION, 0)
            cb.withMethodBody("mh", MethodTypeDesc.of(ConstantDescs.CD_MethodHandle), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.ldc(mhDesc).areturn()
            }
        }
    }

    private fun buildLoadLibraryClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(ClassFile.JAVA_21_VERSION, 0)
            cb.withMethodBody("load", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code
                    .ldc(code.constantPool().stringEntry("foo"))
                    .invokestatic(ClassDesc.of("java.lang.System"), "loadLibrary", MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String))
                    .return_()
            }
        }
}
