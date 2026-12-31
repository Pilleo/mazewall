package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.DiskBackedClassByteMap
import dev.mazewall.sbob.core.internal.DiskZipHygieneStreamer
import dev.mazewall.sbob.core.internal.HierarchyIndex
import dev.mazewall.sbob.core.internal.JdkRuntimeIndex
import dev.mazewall.sbob.core.internal.NativeLibraryClassifier
import dev.mazewall.sbob.core.internal.RtaCallGraphEngine
import dev.mazewall.sbob.core.internal.XrayArtifactLoader
import dev.mazewall.sbob.core.internal.XrayStreamingPartition
import dev.mazewall.sbob.core.internal.XrayUrlSinkClassifier
import dev.mazewall.sbob.core.internal.ZipHygieneScanner
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.Sha256
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.ModuleAttribute
import java.lang.classfile.attribute.ModuleExportInfo
import java.lang.classfile.attribute.SourceFileAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.lang.constant.ModuleDesc
import java.lang.constant.PackageDesc
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.TreeMap
import java.util.zip.CRC32
import java.util.zip.Deflater

class DependencyXrayStreamingReviewTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `OverlayClassByteMap caches keys and exposes base override and overlay-only entries`() {
        val jarPath = tempDir.resolve("overlay.jar")
        val baseA = buildEmptyClass("com/ov/A")
        val overrideA = buildEmptyClass("com/ov/A", "V17")
        val baseB = buildEmptyClass("com/ov/B")
        val overlayOnly = buildEmptyClass("com/ov/Only17")
        Files.write(
            jarPath,
            buildZip(
                listOf(
                    ZipSpec("com/ov/A.class", baseA, method = 0),
                    ZipSpec("com/ov/B.class", baseB, method = 0),
                ),
            ),
        )
        val slices = TreeMap<String, DiskZipHygieneStreamer.VerifiedZipSlice>()
        DiskZipHygieneStreamer.streamVerifiedEntries(jarPath) { verified ->
            slices[verified.entry.name.removeSuffix(".class")] = verified.slice
        }
        val diskMap = DiskBackedClassByteMap(jarPath, slices, jarPath.toString())
        val baseIndex =
            UniverseIndex(
                appClassNames = sortedSetOf("com/ov/A", "com/ov/B"),
                libraryClassNames = emptySet(),
                loaderClassNames = emptySet(),
                classBytesByName = diskMap,
                resourcesByPath = emptyMap(),
                nativeLibraryEntries = emptyList(),
                versionedClassBytes =
                    mapOf(
                        "com/ov/A" to mapOf(17 to overrideA),
                        "com/ov/Only17" to mapOf(17 to overlayOnly),
                    ),
                versionedAppClasses = setOf("com/ov/Only17"),
            )
        val resolved = baseIndex.resolvedFor(17)
        val map = resolved.classBytesByName

        assertEquals(3, map.size)
        assertSame(map.keys, map.keys)
        assertEquals(setOf("com/ov/A", "com/ov/B", "com/ov/Only17"), map.keys)
        assertTrue(map.containsKey("com/ov/B"))
        assertTrue(map.containsKey("com/ov/Only17"))
        assertFalse(map.containsKey("com/ov/Missing"))
        assertArrayEquals(overrideA, map["com/ov/A"])
        assertArrayEquals(baseB, map["com/ov/B"])
        assertArrayEquals(overlayOnly, map["com/ov/Only17"])
        assertEquals(3, map.entries.size)
        assertEquals(setOf("com/ov/A", "com/ov/B", "com/ov/Only17"), map.entries.map { it.key }.toSet())
    }

    @Test
    fun `DiskBackedClassByteMap deflated slice rejects mutation truncation trailing bytes and mid-iteration errors`() {
        val jarPath = tempDir.resolve("deflated.jar")
        val payloadA = "deflated-class-payload-".repeat(20).toByteArray(StandardCharsets.UTF_8)
        val payloadB = "second-deflated-payload-".repeat(12).toByteArray(StandardCharsets.UTF_8)
        val raw =
            buildZip(
                listOf(
                    ZipSpec("com/d/A.class", payloadA, method = 8),
                    ZipSpec("com/d/B.class", payloadB, method = 8),
                ),
            )
        Files.write(jarPath, raw)
        val slices = TreeMap<String, DiskZipHygieneStreamer.VerifiedZipSlice>()
        DiskZipHygieneStreamer.streamVerifiedEntries(jarPath) { verified ->
            slices[verified.entry.name.removeSuffix(".class")] = verified.slice
        }
        val map = DiskBackedClassByteMap(jarPath, slices, jarPath.toString())
        assertArrayEquals(payloadA, map["com/d/A"])
        assertArrayEquals(payloadB, map["com/d/B"])

        // Trailing garbage inside compressed slice length fails closed.
        val sliceA = slices.getValue("com/d/A")
        val inflatedMap =
            DiskBackedClassByteMap(
                jarPath,
                TreeMap(mapOf("com/d/A" to sliceA.copy(compressedSize = sliceA.compressedSize + 1L))),
                jarPath.toString(),
            )
        val trailingErr = assertThrows(SbobFailureException::class.java) { inflatedMap["com/d/A"] }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, trailingErr.exitCode)

        // Mutate deflated payload bytes mid-iteration of entries iterator.
        val iter = map.entries.iterator()
        assertArrayEquals(payloadA, iter.next().value)
        val sliceB = slices.getValue("com/d/B")
        val mutated = raw.clone()
        val bPos = sliceB.dataStart.toInt()
        mutated[bPos] = (mutated[bPos].toInt() xor 0xFF).toByte()
        Files.write(jarPath, mutated)
        val midErr = assertThrows(SbobFailureException::class.java) { iter.next() }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, midErr.exitCode)

        // Truncate deflated slice -> fails closed.
        Files.write(jarPath, raw.copyOf(sliceB.dataStart.toInt() + 1))
        val truncErr = assertThrows(SbobFailureException::class.java) { map["com/d/B"] }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, truncErr.exitCode)

        // Exhausted iterator throws NoSuchElementException.
        Files.write(jarPath, raw)
        val exhausted = map.entries.iterator()
        exhausted.next()
        exhausted.next()
        assertFalse(exhausted.hasNext())
        assertThrows(NoSuchElementException::class.java) { exhausted.next() }
    }

    @Test
    fun `DiskZipHygieneStreamer enforces ZIP64 locator outside tail window LFH gaps STORED DD and budgets`() {
        val data = "hello".toByteArray(StandardCharsets.UTF_8)

        // ZIP64 locator sitting before the 65_535 + 22 tail window via max-length comment.
        val zip64Loc = tempDir.resolve("zip64-loc.jar")
        val locBytes = ByteBuffer
            .allocate(20)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putInt(0x07064b50)
            .array()
        Files.write(zip64Loc, buildZip(listOf(ZipSpec("a.txt", data, 0, cdComment = locBytes)), comment = ByteArray(65_535)))
        val locErr = assertThrows(SbobFailureException::class.java) { DiskZipHygieneStreamer.streamVerifiedEntries(zip64Loc) { _ -> } }
        assertTrue(locErr.message.orEmpty().contains("ZIP64"))

        // Mid-archive gap between entry 0 and entry 1.
        val midGap = tempDir.resolve("mid-gap.jar")
        Files.write(
            midGap,
            buildZip(listOf(ZipSpec("a.txt", data, 0), ZipSpec("b.txt", data, 0)), midGapBeforeEntryIndex = 1 to byteArrayOf(0x55, 0x66)),
        )
        val midGapErr = assertThrows(SbobFailureException::class.java) { DiskZipHygieneStreamer.streamVerifiedEntries(midGap) { _ -> } }
        assertTrue(midGapErr.message.orEmpty().contains("Non-contiguous"))

        // STORED with compressedSize != uncompressedSize.
        val badStoredSize = tempDir.resolve("stored-size.jar")
        Files.write(badStoredSize, buildZip(listOf(ZipSpec("a.txt", data, 0, cdCsizeOverride = data.size + 1))))
        assertThrows(SbobFailureException::class.java) { DiskZipHygieneStreamer.streamVerifiedEntries(badStoredSize) { _ -> } }

        // STORED with FLAG_DATA_DESCRIPTOR.
        val storedDd = tempDir.resolve("stored-dd.jar")
        Files.write(storedDd, buildZip(listOf(ZipSpec("a.txt", data, 0, useDataDescriptor = true, sigDataDescriptor = true))))
        assertThrows(SbobFailureException::class.java) { DiskZipHygieneStreamer.streamVerifiedEntries(storedDd) { _ -> } }

        // Mismatched signatured and raw data descriptors.
        for (sig in listOf(true, false)) {
            val badDd = tempDir.resolve("bad-dd-$sig.jar")
            Files.write(
                badDd,
                buildZip(listOf(ZipSpec("a.txt", data, 8, useDataDescriptor = true, sigDataDescriptor = sig, corruptDdCrc = true))),
            )
            assertThrows(SbobFailureException::class.java) { DiskZipHygieneStreamer.streamVerifiedEntries(badDd) { _ -> } }
        }

        // maxEntryBytes and maxTotalUncompressedBytes enforcement wrap ArchiveBudgetExceededException.
        val okZip = tempDir.resolve("ok.jar")
        Files.write(okZip, buildZip(listOf(ZipSpec("a.txt", ByteArray(64) { 1 }, 8), ZipSpec("b.txt", ByteArray(64) { 2 }, 8))))
        val entryErr =
            assertThrows(SbobFailureException::class.java) {
                DiskZipHygieneStreamer.streamVerifiedEntries(okZip, maxEntryBytes = 32L) { _ -> }
            }
        assertTrue(entryErr.cause is ZipHygieneScanner.ArchiveBudgetExceededException)
        val totalErr =
            assertThrows(SbobFailureException::class.java) {
                DiskZipHygieneStreamer.streamVerifiedEntries(okZip, maxTotalUncompressedBytes = 100L) { _ -> }
            }
        assertTrue(totalErr.cause is ZipHygieneScanner.ArchiveBudgetExceededException)
    }

    @Test
    fun `manifest over 4 MiB fails closed in strict and fallback modes without misleading budget message`() {
        val host = Runtime.version().feature()
        val bigManifest = ("Manifest-Version: 1.0\nX-Pad: " + "M".repeat(4 * 1024 * 1024 + 32) + "\n").toByteArray(StandardCharsets.UTF_8)
        val strictJar = tempDir.resolve("big-manifest-strict.jar")
        Files.write(strictJar, buildZip(listOf(ZipSpec("META-INF/MANIFEST.MF", bigManifest, 8), ZipSpec("com/a/A.class", buildEmptyClass("com/a/A"), 8))))

        val streamerErr =
            assertThrows(SbobFailureException::class.java) {
                DiskZipHygieneStreamer.streamVerifiedEntries(strictJar, onManifestPreRead = { _, _ -> }) { _ -> }
            }
        val cause = streamerErr.cause as? ZipHygieneScanner.ArchiveBudgetExceededException
        assertNotNull(cause)
        assertTrue(cause!!.isMetadataLimit)

        val strictLoaded = XrayArtifactLoader.loadFromJar(strictJar, host)
        assertTrue(strictLoaded.units.isEmpty())
        val strictGap = strictLoaded.globalGaps.single { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT }
        assertTrue(strictGap.why.contains("META-INF/MANIFEST.MF exceeds metadata limit"))
        assertFalse(strictGap.why.contains("Aggregate unpacked bytecode budget exceeded"))

        val fallbackJar = tempDir.resolve("big-manifest-fallback.jar")
        Files.write(fallbackJar, Files.readAllBytes(strictJar) + "TRAIL".toByteArray(StandardCharsets.UTF_8))
        val fbLoaded = XrayArtifactLoader.loadFromJar(fallbackJar, host)
        assertTrue(fbLoaded.units.isEmpty())
        val fbGap = fbLoaded.globalGaps.single { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT }
        assertTrue(fbGap.why.contains("META-INF/MANIFEST.MF exceeds metadata limit"))
    }

    @Test
    fun `entry named aggregate failing strict CD CRC-32 still falls back cleanly`() {
        val host = Runtime.version().feature()
        val classBytes = buildEmptyClass("com/acme/aggregate")
        val jarPath = tempDir.resolve("aggregate-crc.jar")
        val raw = buildZip(listOf(ZipSpec("com/acme/aggregate.class", classBytes, method = 0, corruptCdCrcOnly = true)))
        Files.write(jarPath, raw)

        val loaded = XrayArtifactLoader.loadFromJar(jarPath, host)
        val unit = loaded.units.single()
        assertEquals(Sha256.hex(raw), unit.sha256)
        assertTrue(unit.initialGaps.any { it.code == XrayGuaranteeGapCode.ZIP_HYGIENE_FALLBACK })
        assertTrue(loaded.globalGaps.none { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT })
    }

    @Test
    fun `oversized non-manifest metadata emits UNANALYZED_ARTIFACT gap in strict and fallback modes`() {
        val host = Runtime.version().feature()
        val bigService = ByteArray(4 * 1024 * 1024 + 64) { 'S'.code.toByte() }
        val strictJar = tempDir.resolve("big-meta-strict.jar")
        Files.write(
            strictJar,
            buildZip(
                listOf(
                    ZipSpec("META-INF/services/com.example.Big", bigService, method = 8),
                    ZipSpec("com/m/App.class", buildEmptyClass("com/m/App"), method = 8),
                ),
            ),
        )
        val strictUnit = XrayArtifactLoader.loadFromJar(strictJar, host).units.single()
        assertNull(strictUnit.universe.readResource("META-INF/services/com.example.Big"))
        val strictGap = strictUnit.initialGaps.single { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT }
        assertEquals(XrayGuaranteeGapSeverity.INCOMPLETE, strictGap.severity)
        assertTrue("META-INF/services/com.example.Big" in strictGap.sampleWitnesses)

        val fbJar = tempDir.resolve("big-meta-fb.jar")
        Files.write(fbJar, Files.readAllBytes(strictJar) + "TRAIL".toByteArray(StandardCharsets.UTF_8))
        val fbUnit = XrayArtifactLoader.loadFromJar(fbJar, host).units.single()
        assertNull(fbUnit.universe.readResource("META-INF/services/com.example.Big"))
        val fbGap = fbUnit.initialGaps.single { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT }
        assertTrue("META-INF/services/com.example.Big" in fbGap.sampleWitnesses)
    }

    @Test
    fun `fallback handles custom module-info corrupt loader class extensionless Fat Mach-O and exact SHA-256`() {
        val host = Runtime.version().feature()
        val depJar = buildZip(listOf(ZipSpec("com/fb/Dep.class", buildEmptyClass("com/fb/Dep"), 8)))
        val bigFatMachO = buildExtensionlessFatMachOPast64KiB()
        val bogusCafe = ByteArray(128).also {
            ByteBuffer
            .wrap(it)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(0, 0xCAFE_BABE.toInt())
            .putInt(4, 1)
        }
        val jarPath = tempDir.resolve("fallback-parity.jar")
        val raw =
            buildZip(
                listOf(
                    ZipSpec("mylib/dep.jar", depJar, 0),
                    ZipSpec("org/springframework/boot/loader/launch/JarLauncher.class", byteArrayOf(1, 2, 3, 4), 0),
                    ZipSpec("custom/module-info.class", buildModuleInfo("com.custom.mod", "2.0.0"), 8),
                    ZipSpec("custom/com/app/Main.class", buildEmptyClass("com/app/Main"), 8),
                    ZipSpec("native/universal_bin", bigFatMachO, 8),
                    ZipSpec("data/not_macho.bin", bogusCafe, 0),
                    ZipSpec(
                        "META-INF/MANIFEST.MF",
                        (
                            "Manifest-Version: 1.0\n" +
                                "Main-Class: org.springframework.boot.loader.launch.JarLauncher\n" +
                                "Spring-Boot-Lib: mylib/\n" +
                                "Spring-Boot-Classes: custom/\n"
                        ).toByteArray(StandardCharsets.UTF_8),
                        0,
                    ),
                ),
            ) + "TRAILING-FALLBACK-SHA".toByteArray(StandardCharsets.UTF_8)
        Files.write(jarPath, raw)

        val loaded = XrayArtifactLoader.loadFromJar(jarPath, host)
        val outer = loaded.units.first { it.location.endsWith("!/custom") }
        assertEquals(Sha256.hex(raw), outer.sha256)
        assertEquals("module:com.custom.mod", outer.id)
        assertFalse("module-info" in outer.universe.allClassNames)
        assertTrue("com/app/Main" in outer.universe.allClassNames)
        assertTrue(outer.initialGaps.none { it.code == XrayGuaranteeGapCode.UNANALYZED_CLASSFILE })
        assertTrue(loaded.globalGaps.any { it.code == XrayGuaranteeGapCode.NON_JVM_IMAGE_CONTENT_UNSCANNED })
        assertEquals(listOf("native/universal_bin"), outer.universe.nativeLibraryEntries.map { it.entryPath })
        assertFalse(NativeLibraryClassifier.isXrayNativeLibraryHeader("data/not_macho.bin", bogusCafe, totalSize = null))
        assertFalse(NativeLibraryClassifier.isXrayNativeLibraryHeader("com/app/Fake.class", bigFatMachO, totalSize = null))
    }

    @Test
    fun `strict non-class probe verifies 0-byte and sub-64KiB entries on pass 1 and matches single-open SHA-256`() {
        val jarPath = tempDir.resolve("single-pass.jar")
        val small = ByteArray(1_024) { (it and 0x7F).toByte() }
        val exactCap = ByteArray(NativeLibraryClassifier.HEADER_PROBE_BYTES) { 0x33 }
        val raw =
            buildZip(
                listOf(
                    ZipSpec("empty.bin", ByteArray(0), 0),
                    ZipSpec("small.bin", small, 8),
                    ZipSpec("cap.bin", exactCap, 8),
                    ZipSpec("com/s/App.class", buildEmptyClass("com/s/App"), 8),
                ),
            )
        Files.write(jarPath, raw)

        val partition = XrayStreamingPartition.EntryPartition()
        var recordedSha = ""
        DiskZipHygieneStreamer.streamVerifiedEntries(
            path = jarPath,
            onArchiveSha256 = { recordedSha = it },
        ) { verified ->
            if (!verified.entry.name.endsWith(".class")) {
                verified.openStream().use { stream ->
                    XrayStreamingPartition.ingestNonClassStream(verified.entry.name, stream, verified.entry.uncompressedSize, partition)
                }
                assertTrue(verified.isVerified, "Expected single-pass verification for ${verified.entry.name}")
            }
        }
        assertEquals(Sha256.hex(raw), recordedSha)
        assertEquals(
            Sha256.hex(raw),
            XrayArtifactLoader
            .loadFromJar(jarPath, Runtime.version().feature())
            .units
            .single()
            .sha256,
        )
    }

    @Test
    fun `HierarchyIndex preserves duplicate-method lastOrNull interface-first field DFS safe SourceFile header queries and 512 LRU bound`() {
        val classBytes = linkedMapOf<String, ByteArray>()
        classBytes["test/Iface"] = buildFieldClass("test/Iface", isInterface = true, fieldName = "SHARED", flags = ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT)
        classBytes["test/Super"] = buildFieldClass("test/Super", isInterface = false, fieldName = "SHARED", flags = ClassFile.ACC_PUBLIC)
        classBytes["test/Sub"] = buildSubClass("test/Sub", "test/Super", listOf("test/Iface"))
        classBytes["test/Dup"] = buildDuplicateInitClass("test/Dup")
        classBytes["test/BadSrc"] = buildEmptyClass("test/BadSrc", sourceFile = "../Evil.java")
        classBytes["test/GoodSrc"] = buildEmptyClass("test/GoodSrc", sourceFile = "GoodSrc.java")

        val counting = CountingUniverse(classBytes)
        JdkRuntimeIndex.open(null).use { jdk ->
            val h = HierarchyIndex(counting, jdk)
            assertEquals("test/Iface", h.resolveDeclaringFieldOwner("test/Sub", "SHARED", "I"))
            assertNull(h.sourceFileOf("test/BadSrc"))
            assertEquals("GoodSrc.java", h.sourceFileOf("test/GoodSrc"))
            val dupMethod = h.findMethod(MethodSignature("test/Dup", "<init>", "()V"))
            assertNotNull(dupMethod)
            // The second <init>()V carries ACC_SYNTHETIC so lastOrNull is distinguished from firstOrNull.
            assertTrue((dupMethod!!.flags().flagsMask() and ClassFile.ACC_SYNTHETIC) != 0)
        }

        // Exact MAX_MODEL_CACHE_ENTRIES hit vs MAX_MODEL_CACHE_ENTRIES + 1 eviction boundary, plus zero-churn header queries.
        val limit = HierarchyIndex.MAX_MODEL_CACHE_ENTRIES
        assertEquals(512, limit)
        val exactLimit = linkedMapOf<String, ByteArray>()
        repeat(limit) { i ->
            val name = "p/C%04d".format(i)
            exactLimit[name] = buildEmptyClass(name)
        }
        val uExact = CountingUniverse(exactLimit)
        JdkRuntimeIndex.open(null).use { jdk ->
            val h = HierarchyIndex(uExact, jdk)
            uExact.reads.clear()
            assertNotNull(h.modelOf("p/C0000"))
            assertEquals(0, uExact.reads["p/C0000"] ?: 0)
        }

        val overLimit = LinkedHashMap(exactLimit).apply { put("p/C%04d".format(limit), buildSubClass("p/C%04d".format(limit), "p/C0000", emptyList())) }
        val uOver = CountingUniverse(overLimit)
        JdkRuntimeIndex.open(null).use { jdk ->
            val h = HierarchyIndex(uOver, jdk)
            uOver.reads.clear()
            assertTrue(h.hasClass("p/C0000"))
            assertFalse(h.hasClass("p/Missing"))
            assertEquals("p/C0000", h.superNameOf("p/C%04d".format(limit)))
            assertNull(h.superNameOf("p/Missing"))
            assertEquals(ClassFile.ACC_PUBLIC, h.classFlagsOf("p/C0000"))
            assertNull(h.classFlagsOf("p/Missing"))
            assertEquals(ClassFile.ACC_PUBLIC, h.methodFlagsOf(MethodSignature("p/C0000", "<init>", "()V")))
            assertNull(h.methodFlagsOf(MethodSignature("p/C0000", "missing", "()V")))
            assertNull(h.methodFlagsOf(MethodSignature("p/Missing", "<init>", "()V")))
            assertEquals(0, uOver.reads.values.sum())
            assertNotNull(h.modelOf("p/C0000"))
            assertEquals(1, uOver.reads["p/C0000"] ?: 0)
        }
    }

    @Test
    fun `nested JAR with manifest over 4 MiB fails closed without emitting units`() {
        val host = Runtime.version().feature()
        val bigManifest = ("Manifest-Version: 1.0\nX-Pad: " + "M".repeat(4 * 1024 * 1024 + 32) + "\n").toByteArray(StandardCharsets.UTF_8)
        val nestedBadJar =
            buildZip(
                listOf(
                    ZipSpec("META-INF/MANIFEST.MF", bigManifest, 8),
                    ZipSpec("com/nested/App.class", buildEmptyClass("com/nested/App"), 8),
                ),
            ) + "TRAIL".toByteArray(StandardCharsets.UTF_8)
        val outerFatJar = tempDir.resolve("outer-nested-big-manifest.jar")
        Files.write(outerFatJar, buildZip(listOf(ZipSpec("BOOT-INF/lib/bad.jar", nestedBadJar, 8))))

        val loaded = XrayArtifactLoader.loadFromJar(outerFatJar, host)
        assertTrue(loaded.units.isEmpty())
        val gap = loaded.globalGaps.single { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT }
        assertTrue(gap.subject.endsWith("!/BOOT-INF/lib/bad.jar"))
        assertTrue(gap.why.contains("META-INF/MANIFEST.MF exceeds metadata limit"))
    }

    @Test
    fun `fallback fat JAR with only custom module-info preserves loader main class in springLoaderGap`() {
        val host = Runtime.version().feature()
        val loaderClass = "org.springframework.boot.loader.launch.JarLauncher"
        val depJar = buildZip(listOf(ZipSpec("com/fb/Dep.class", buildEmptyClass("com/fb/Dep"), 8)))
        val fatJar = tempDir.resolve("fallback-modinfo-only.jar")
        val raw =
            buildZip(
                listOf(
                    ZipSpec("mylib/dep.jar", depJar, 0),
                    ZipSpec("org/springframework/boot/loader/launch/JarLauncher.class", byteArrayOf(1, 2, 3, 4), 0),
                    ZipSpec("custom/module-info.class", buildModuleInfo("com.custom.onlymod", "1.0.0"), 8),
                    ZipSpec(
                        "META-INF/MANIFEST.MF",
                        (
                            "Manifest-Version: 1.0\n" +
                                "Main-Class: $loaderClass\n" +
                                "Spring-Boot-Lib: mylib/\n" +
                                "Spring-Boot-Classes: custom/\n"
                        ).toByteArray(StandardCharsets.UTF_8),
                        0,
                    ),
                ),
            ) + "TRAILING".toByteArray(StandardCharsets.UTF_8)
        Files.write(fatJar, raw)

        val loaded = XrayArtifactLoader.loadFromJar(fatJar, host)
        val gap = loaded.globalGaps.single { it.code == XrayGuaranteeGapCode.NON_JVM_IMAGE_CONTENT_UNSCANNED }
        assertTrue(gap.why.contains("'$loaderClass'"), "Expected loader class name in: ${gap.why}")
    }

    @Test
    fun `lazy XrayUrlSinkClassifier skips call-graph rebuild without ambiguous URL sinks and preserves all verdicts with them`() {
        val cleanBytes = mapOf("com/clean/App" to buildEmptyClass("com/clean/App"))
        val cleanJar = tempDir.resolve("clean-no-url.jar")
        Files.write(cleanJar, buildZip(listOf(ZipSpec("com/clean/App.class", cleanBytes.getValue("com/clean/App"), 8))))
        JdkRuntimeIndex.open(null).use { jdk ->
            val hierarchy = HierarchyIndex(CountingUniverse(cleanBytes), jdk)
            val noGraphOutcome = RtaCallGraphEngine.analyzeSinglePassRaw(CountingUniverse(cleanBytes), jdk, hierarchy = hierarchy, recordGraphDetails = false, sortVisitedMethods = false)
            assertTrue(noGraphOutcome.callGraph.callEdges.isEmpty())
            var providerCalls = 0
            val passthrough =
                XrayUrlSinkClassifier.filterXrayEffects(
                    caller = MethodSignature("com/clean/App", "<init>", "()V"),
                    sinkCallee = MethodSignature("java/io/FileInputStream", "<init>", "(Ljava/lang/String;)V"),
                    rawEffects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                    hierarchy = hierarchy,
                    sliceContextProvider = {
                        providerCalls++
                        error("Should not materialize SliceUrlContext for non-URL sink")
                    },
                )
            assertEquals(0, providerCalls)
            assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ), passthrough.effects)
        }
        val cleanReport = DependencyXrayScanner.scanJar(cleanJar)
        assertEquals(XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS, cleanReport.completeness)
        assertTrue(
            cleanReport.artifacts
                .single()
                .effects
                .isEmpty(),
        )

        val urlJar = tempDir.resolve("ambiguous-url-verdicts.jar")
        Files.write(urlJar, buildZip(listOf(ZipSpec("com/url/Demo.class", buildUrlVerdictsClass(), 8))))
        val urlReport = DependencyXrayScanner.scanJar(urlJar)
        val urlArtifact = urlReport.artifacts.single()
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in urlArtifact.effects)
        assertTrue(urlReport.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS && it.sampleWitnesses.any { w -> "readExternal" in w } })

        val localOnlyJar = tempDir.resolve("local-url-only.jar")
        Files.write(localOnlyJar, buildZip(listOf(ZipSpec("com/url/Local.class", buildLocalUrlOnlyClass(), 8))))
        val localReport = DependencyXrayScanner.scanJar(localOnlyJar)
        assertFalse(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in localReport.artifacts.single().effects)
        assertTrue(localReport.guaranteeGaps.none { it.code == XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS })

        val externalOnlyJar = tempDir.resolve("external-url-only.jar")
        Files.write(externalOnlyJar, buildZip(listOf(ZipSpec("com/url/Ext.class", buildExternalUrlOnlyClass(), 8))))
        val extReport = DependencyXrayScanner.scanJar(externalOnlyJar)
        assertFalse(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in extReport.artifacts.single().effects)
        assertTrue(extReport.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS && it.sampleWitnesses.any { w -> "readExternal" in w } })
    }

    private class CountingUniverse(
        private val bytesByName: Map<String, ByteArray>,
    ) : ClasspathUniverse {
        val reads = HashMap<String, Int>()
        override val runtimeKind: RuntimeKind = RuntimeKind.HOTSPOT_AOT
        override val packagingLayout: PackagingLayout = PackagingLayout.FAT_JAR
        override val jarName: String = "counting.jar"
        override val mainAttributes: Map<String, String> = emptyMap()
        override val allClassNames: Set<String> = bytesByName.keys
        override val appClassNames: Set<String> = bytesByName.keys
        override val libraryClassNames: Set<String> = emptySet()
        override val loaderClassNames: Set<String> = emptySet()
        override val nativeLibraryEntries: List<ClasspathUniverse.NativeLibraryEntry> = emptyList()
        override val canonicalContentSha256: String = ""
        override val unsealedArchiveSha256: String = ""
        override val isSignedOuterJar: Boolean = false

        override fun findClassBytes(internalName: String): ByteArray? {
            reads[internalName] = (reads[internalName] ?: 0) + 1
            return bytesByName[internalName]
        }

        override fun readResource(path: String): ByteArray? = null

        override fun readAllResources(path: String): List<ByteArray> = emptyList()

        override fun listResources(prefix: String): List<String> = emptyList()

        override fun validateHygiene() = Unit
    }

    private fun buildExtensionlessFatMachOPast64KiB(): ByteArray {
        val out = ByteArray(100_000)
        val buf = ByteBuffer.wrap(out).order(ByteOrder.BIG_ENDIAN)
        buf.putInt(0, 0xCAFE_BABE.toInt())
        buf.putInt(4, 1)
        buf.putInt(16, 64)
        buf.putInt(20, 80_000)
        val le = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        le.putInt(64, 0xFEED_FACF.toInt())
        le.putInt(76, 6)
        return out
    }

    private fun buildUrlVerdictsClass(): ByteArray {
        val urlCd = ClassDesc.of("java.net.URL")
        val strCd = ConstantDescs.CD_String
        val inCd = ClassDesc.of("java.io.InputStream")
        val selfCd = ClassDesc.ofInternalName("com/url/Demo")
        return ClassFile.of().build(selfCd) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("httpProvider", MethodTypeDesc.of(urlCd), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.new_(urlCd)
                code.dup()
                code.ldc(code.constantPool().stringEntry("https://example.invalid/data"))
                code.invokespecial(urlCd, "<init>", MethodTypeDesc.of(ConstantDescs.CD_void, strCd))
                code.areturn()
            }
            cb.withMethodBody("readForwarded", MethodTypeDesc.of(inCd), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.invokestatic(selfCd, "httpProvider", MethodTypeDesc.of(urlCd))
                code.invokevirtual(urlCd, "openStream", MethodTypeDesc.of(inCd))
                code.areturn()
            }
            cb.withMethodBody("readExternal", MethodTypeDesc.of(inCd, urlCd), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.aload(0)
                code.invokevirtual(urlCd, "openStream", MethodTypeDesc.of(inCd))
                code.areturn()
            }
        }
    }

    private fun buildLocalUrlOnlyClass(): ByteArray {
        val urlCd = ClassDesc.of("java.net.URL")
        val clsCd = ClassDesc.of("java.lang.Class")
        val strCd = ConstantDescs.CD_String
        val inCd = ClassDesc.of("java.io.InputStream")
        val selfCd = ClassDesc.ofInternalName("com/url/Local")
        return ClassFile.of().build(selfCd) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("readLocal", MethodTypeDesc.of(inCd), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.ldc(selfCd)
                code.ldc(code.constantPool().stringEntry("/res.txt"))
                code.invokevirtual(clsCd, "getResource", MethodTypeDesc.of(urlCd, strCd))
                code.invokevirtual(urlCd, "openStream", MethodTypeDesc.of(inCd))
                code.areturn()
            }
        }
    }

    private fun buildExternalUrlOnlyClass(): ByteArray {
        val urlCd = ClassDesc.of("java.net.URL")
        val inCd = ClassDesc.of("java.io.InputStream")
        val selfCd = ClassDesc.ofInternalName("com/url/Ext")
        return ClassFile.of().build(selfCd) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("readExternal", MethodTypeDesc.of(inCd, urlCd), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.aload(0)
                code.invokevirtual(urlCd, "openStream", MethodTypeDesc.of(inCd))
                code.areturn()
            }
        }
    }

    private fun buildEmptyClass(
        internalName: String,
        sourceFile: String? = null,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            if (sourceFile != null) cb.with(SourceFileAttribute.of(sourceFile))
            cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                code.return_()
            }
        }

    private fun buildDuplicateInitClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                code.return_()
            }
            cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_SYNTHETIC) { code ->
                code.aload(0)
                code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                code.return_()
            }
        }

    private fun buildFieldClass(
        internalName: String,
        isInterface: Boolean,
        fieldName: String,
        flags: Int,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(flags)
            val fieldFlags = if (isInterface) ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC or ClassFile.ACC_FINAL else ClassFile.ACC_PUBLIC
            cb.withField(fieldName, ConstantDescs.CD_int, fieldFlags)
        }

    private fun buildSubClass(
        internalName: String,
        superInternal: String,
        interfaces: List<String>,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withSuperclass(ClassDesc.ofInternalName(superInternal))
            cb.withInterfaceSymbols(interfaces.map(ClassDesc::ofInternalName))
            cb.withMethodBody("<init>", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ClassDesc.ofInternalName(superInternal), "<init>", ConstantDescs.MTD_void)
                code.return_()
            }
        }

    private fun buildModuleInfo(
        moduleName: String,
        moduleVersion: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.of("module-info")) { cb ->
            cb.withVersion(65, 0)
            cb.withFlags(ClassFile.ACC_MODULE)
            cb.with(
                ModuleAttribute.of(ModuleDesc.of(moduleName)) { mb ->
                    mb.moduleVersion(moduleVersion)
                    mb.exports(ModuleExportInfo.of(PackageDesc.of(moduleName), 0))
                },
            )
        }

    private data class ZipSpec(
        val name: String,
        val payload: ByteArray,
        val method: Int,
        val useDataDescriptor: Boolean = false,
        val sigDataDescriptor: Boolean = false,
        val corruptDdCrc: Boolean = false,
        val corruptCdCrcOnly: Boolean = false,
        val cdCsizeOverride: Int? = null,
        val cdComment: ByteArray = ByteArray(0),
    )

    private fun buildZip(
        entries: List<ZipSpec>,
        midGapBeforeEntryIndex: Pair<Int, ByteArray>? = null,
        comment: ByteArray = ByteArray(0),
    ): ByteArray {
        val out = ByteArrayOutputStream()
        val cd = ByteArrayOutputStream()
        entries.forEachIndexed { idx, entry ->
            if (midGapBeforeEntryIndex != null && midGapBeforeEntryIndex.first == idx) {
                out.write(midGapBeforeEntryIndex.second)
            }
            writeZipEntry(out, cd, entry)
        }
        val cdOffset = out.size()
        val cdBytes = cd.toByteArray()
        out.write(cdBytes)
        val eocd = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN)
        eocd.putInt(0x06054b50)
        eocd.putShort(0)
        eocd.putShort(0)
        eocd.putShort(entries.size.toShort())
        eocd.putShort(entries.size.toShort())
        eocd.putInt(cdBytes.size)
        eocd.putInt(cdOffset)
        eocd.putShort(comment.size.toShort())
        out.write(eocd.array())
        out.write(comment)
        return out.toByteArray()
    }

    private fun writeZipEntry(
        out: ByteArrayOutputStream,
        cd: ByteArrayOutputStream,
        entry: ZipSpec,
    ) {
        val lfhOffset = out.size()
        val nameBytes = entry.name.toByteArray(StandardCharsets.UTF_8)
        val crc = CRC32().apply { update(entry.payload) }.value.toInt()
        val compressed = if (entry.method == 8) deflateRaw(entry.payload) else entry.payload
        val flags = if (entry.useDataDescriptor) 0x0008 else 0
        val lfh = ByteBuffer.allocate(30).order(ByteOrder.LITTLE_ENDIAN)
        lfh
            .putInt(0x04034b50)
            .putShort(20)
            .putShort(flags.toShort())
            .putShort(entry.method.toShort())
            .putShort(0)
            .putShort(0)
        lfh.putInt(if (entry.useDataDescriptor) 0 else crc)
        lfh.putInt(if (entry.useDataDescriptor) 0 else compressed.size)
        lfh.putInt(if (entry.useDataDescriptor) 0 else entry.payload.size)
        lfh.putShort(nameBytes.size.toShort()).putShort(0)
        out.write(lfh.array())
        out.write(nameBytes)
        out.write(compressed)
        if (entry.useDataDescriptor) {
            val dd = ByteBuffer.allocate(if (entry.sigDataDescriptor) 16 else 12).order(ByteOrder.LITTLE_ENDIAN)
            if (entry.sigDataDescriptor) dd.putInt(0x08074b50)
            dd.putInt(if (entry.corruptDdCrc) crc xor 1 else crc).putInt(compressed.size).putInt(entry.payload.size)
            out.write(dd.array())
        }
        val cdh = ByteBuffer.allocate(46).order(ByteOrder.LITTLE_ENDIAN)
        cdh
            .putInt(0x02014b50)
            .putShort(20)
            .putShort(20)
            .putShort(flags.toShort())
            .putShort(entry.method.toShort())
            .putShort(0)
            .putShort(0)
        cdh.putInt(if (entry.corruptCdCrcOnly) crc xor 1 else crc)
        cdh.putInt(entry.cdCsizeOverride ?: compressed.size)
        cdh.putInt(entry.payload.size)
        cdh
            .putShort(nameBytes.size.toShort())
            .putShort(0)
            .putShort(entry.cdComment.size.toShort())
            .putShort(0)
            .putShort(0)
            .putInt(0)
            .putInt(lfhOffset)
        cd.write(cdh.array())
        cd.write(nameBytes)
        cd.write(entry.cdComment)
    }

    private fun deflateRaw(data: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.BEST_SPEED, true)
        return try {
            deflater.setInput(data)
            deflater.finish()
            val out = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            while (!deflater.finished()) {
                val n = deflater.deflate(buf)
                if (n > 0) out.write(buf, 0, n)
            }
            out.toByteArray()
        } finally {
            deflater.end()
        }
    }
}
