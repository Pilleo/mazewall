package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.UniverseScanner
import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeBuilder
import java.lang.constant.ClassDesc
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicCallSiteDesc
import java.lang.constant.MethodHandleDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Path

/** Multi-Release JAR overlays, Linux-only native library detection and new/inherited JDK sinks. */
class MultiReleaseAndSinkTest {
    private val helper = "com/mr/Helper"
    private val mrManifest = "Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\n".encodeToByteArray()

    @Test
    fun `multi-release overlay replaces the base class only when its version is at most the target JDK`(
        @TempDir tmp: Path,
    ) {
        val activeJar = buildMrApp(tmp.resolve("mr21.jar"), overlayVersion = 21, multiRelease = true)
        val active = SbobGenerator.analyze(FatJarUniverse.open(activeJar))
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in active.processEffects)

        val sealed = JarSealer.sealFatJar(activeJar, tmp.resolve("mr21-sealed.jar"))
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in sealed.processEffects)
        assertEquals("mr21.jar", sealed.jvmProfile.subject.jarName)

        val future = SbobGenerator.analyze(FatJarUniverse.open(buildMrApp(tmp.resolve("mr99.jar"), overlayVersion = 99, multiRelease = true)))
        assertFalse(JvmEffect.JVM_EFFECT_PROCESS_EXEC in future.processEffects)

        val plain = SbobGenerator.analyze(FatJarUniverse.open(buildMrApp(tmp.resolve("plain.jar"), overlayVersion = 21, multiRelease = false)))
        assertFalse(JvmEffect.JVM_EFFECT_PROCESS_EXEC in plain.processEffects)
    }

    @Test
    fun `canonical content hash is computed over the archive and not the resolved multi-release view`(
        @TempDir tmp: Path,
    ) {
        val jar = buildMrApp(tmp.resolve("mr-hash.jar"), overlayVersion = 21, multiRelease = true)
        val universe = FatJarUniverse.open(jar)
        val expected = universe.canonicalContentSha256
        val res = SbobGenerator.analyze(universe)
        assertEquals(expected, res.canonicalContentSha256)
        assertEquals(expected, SbobGenerator.analyze(FatJarUniverse.open(jar)).canonicalContentSha256)
    }

    @Test
    fun `overlay-only class in a multi-release jar is analyzed`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("mr-only.jar")) {
                libEntry("mr.jar", "META-INF/MANIFEST.MF", mrManifest)
                libEntry(
                    "mr.jar",
                    "META-INF/versions/17/com/mr/OnlyNew.class",
                    SyntheticSpringJarBuilder.buildClass("com/mr/OnlyNew", 61) { cb ->
                        SyntheticSpringJarBuilder.addVoidMethod(cb, "run") { code ->
                            emitProcessStart(code)
                            code.return_()
                        }
                    },
                )
                mainCalling("com/mr/OnlyNew")
            }
        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in res.processEffects)
    }

    @Test
    fun `only Linux shared objects count as bundled native libraries`(
        @TempDir tmp: Path,
    ) {
        val foreignOnly =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("foreign.jar")) {
                libEntry("sqlite.jar", "org/sqlite/native/Windows/x86_64/sqlitejdbc.dll", "MZ".encodeToByteArray())
                libEntry("sqlite.jar", "org/sqlite/native/Mac/aarch64/libsqlitejdbc.dylib", "MACHO".encodeToByteArray())
            }
        val foreignRes = SbobGenerator.analyze(FatJarUniverse.open(foreignOnly))
        assertFalse(foreignRes.jvmProfile.nativeLibraries.startupScratchUnpack)

        val withLinux =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("linux.jar")) {
                libEntry("sqlite.jar", "org/sqlite/native/Windows/x86_64/sqlitejdbc.dll", "MZ".encodeToByteArray())
                libEntry("sqlite.jar", "org/sqlite/native/Linux/x86_64/libsqlitejdbc.so", "ELF".encodeToByteArray())
            }
        val linuxRes = SbobGenerator.analyze(FatJarUniverse.open(withLinux))
        assertTrue(linuxRes.jvmProfile.nativeLibraries.startupScratchUnpack)
        assertTrue(
            linuxRes.jvmProfile.nativeLibraries.bundledLoadAllowed
                .none { it.toString().contains(".dll") },
        )

        val duckdbForeignOnly =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("duckdb-foreign.jar")) {
                libEntry("duckdb.jar", "libduckdb_java.so_macos_arm64", "MACHO".encodeToByteArray())
                libEntry("duckdb.jar", "libduckdb_java.so_windows_amd64", "MZ".encodeToByteArray())
            }
        val duckdbForeignRes = SbobGenerator.analyze(FatJarUniverse.open(duckdbForeignOnly))
        assertFalse(duckdbForeignRes.jvmProfile.nativeLibraries.startupScratchUnpack)
        assertTrue(
            duckdbForeignRes.jvmProfile.nativeLibraries.bundledLoadAllowed
                .isEmpty(),
        )

        val duckdbLinux =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("duckdb-linux.jar")) {
                libEntry("duckdb.jar", "libduckdb_java.so_linux_amd64", "ELF".encodeToByteArray())
                libEntry("duckdb.jar", "libduckdb_java.so_macos_arm64", "MACHO".encodeToByteArray())
                libEntry("duckdb.jar", "libduckdb_java.so_windows_amd64", "MZ".encodeToByteArray())
            }
        val duckdbLinuxRes = SbobGenerator.analyze(FatJarUniverse.open(duckdbLinux))
        assertTrue(duckdbLinuxRes.jvmProfile.nativeLibraries.startupScratchUnpack)
        val allowedPaths =
            duckdbLinuxRes.jvmProfile.nativeLibraries.bundledLoadAllowed
                .map { it.toString() }
        assertEquals(1, allowedPaths.size)
        assertTrue(allowedPaths.single().contains("libduckdb_java.so_linux_amd64"))
        assertTrue(allowedPaths.none { it.contains("macos") || it.contains("windows") })
    }

    @Test
    fun `shared library and versioned entry name parsing`() {
        assertTrue(UniverseScanner.isLinuxSharedLibrary("lib/libx.so"))
        assertTrue(UniverseScanner.isLinuxSharedLibrary("lib/libx.so.1.2"))
        assertTrue(UniverseScanner.isLinuxSharedLibrary("LIB/LIBX.SO"))
        assertTrue(UniverseScanner.isLinuxSharedLibrary("libduckdb_java.so_linux_amd64"))
        assertTrue(UniverseScanner.isLinuxSharedLibrary("libduckdb_java.so_linux_arm64"))
        assertFalse(UniverseScanner.isLinuxSharedLibrary("lib/x.dll"))
        assertFalse(UniverseScanner.isLinuxSharedLibrary("lib/libx.dylib"))
        assertFalse(UniverseScanner.isLinuxSharedLibrary("lib/libx.jnilib"))
        assertFalse(UniverseScanner.isLinuxSharedLibrary("lib/libx.so.bak"))
        assertFalse(UniverseScanner.isLinuxSharedLibrary("lib/libx.sox"))
        assertFalse(UniverseScanner.isLinuxSharedLibrary("libduckdb_java.so_macos_arm64"))
        assertFalse(UniverseScanner.isLinuxSharedLibrary("libduckdb_java.so_windows_amd64"))
        assertFalse(UniverseScanner.isLinuxSharedLibrary("libduckdb_java.so_freebsd_amd64"))
        assertFalse(UniverseScanner.isLinuxSharedLibrary("libduckdb_java.so_linux_amd64.sha256"))

        assertEquals(21 to "com/a/B", UniverseScanner.parseVersionedClassEntry("META-INF/versions/21/com/a/B.class"))
        assertNull(UniverseScanner.parseVersionedClassEntry("META-INF/versions/21/module-info.class"))
        assertNull(UniverseScanner.parseVersionedClassEntry("META-INF/versions/x/com/a/B.class"))
        assertNull(UniverseScanner.parseVersionedClassEntry("com/a/B.class"))
    }

    @Test
    fun `RandomAccessFile read-only mode is FS_READ while write or unknown modes add FS_WRITE_MUTATE`(
        @TempDir tmp: Path,
    ) {
        val readOnly = analyzeMain(tmp.resolve("raf-r.jar")) { code -> emitRandomAccessFile(code) { SyntheticSpringJarBuilder.ldcString(it, "r") } }
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in readOnly)
        assertFalse(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in readOnly)

        val readWrite = analyzeMain(tmp.resolve("raf-rw.jar")) { code -> emitRandomAccessFile(code) { SyntheticSpringJarBuilder.ldcString(it, "rw") } }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in readWrite)

        val dynamic =
            analyzeMain(tmp.resolve("raf-dyn.jar")) { code ->
                emitRandomAccessFile(code) {
                    it.aload(0)
                    it.iconst_0()
                    it.aaload()
                }
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in dynamic)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in dynamic)
    }

    @Test
    fun `inherited JDK sink declared on a supertype resolves through the static receiver type`(
        @TempDir tmp: Path,
    ) {
        val effects =
            analyzeMain(tmp.resolve("ssl.jar")) { code ->
                code.aconst_null()
                SyntheticSpringJarBuilder.ldcString(code, "db.internal")
                code.iconst_1()
                code.invokevirtual(
                    ClassDesc.ofInternalName("javax/net/ssl/SSLSocketFactory"),
                    "createSocket",
                    MethodTypeDesc.ofDescriptor("(Ljava/lang/String;I)Ljava/net/Socket;"),
                )
                code.pop()
            }
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in effects)
    }

    @Test
    fun `new FileWriter sink reports FS_WRITE_MUTATE`(
        @TempDir tmp: Path,
    ) {
        val effects =
            analyzeMain(tmp.resolve("fw.jar")) { code ->
                code.new_(ClassDesc.ofInternalName("java/io/FileWriter"))
                code.dup()
                SyntheticSpringJarBuilder.ldcString(code, "/tmp/out")
                code.invokespecial(
                    ClassDesc.ofInternalName("java/io/FileWriter"),
                    "<init>",
                    MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V"),
                )
                code.pop()
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in effects)
    }

    @Test
    fun `invokedynamic method reference to Files readString reports FS_READ only`(
        @TempDir tmp: Path,
    ) {
        val effects =
            analyzeMain(tmp.resolve("mref-readstring.jar")) { code ->
                emitMethodRef(
                    code,
                    DirectMethodHandleDesc.Kind.STATIC,
                    "java/nio/file/Files",
                    "readString",
                    "(Ljava/nio/file/Path;)Ljava/lang/String;",
                    "apply",
                    "()Ljava/util/function/Function;",
                    "(Ljava/lang/Object;)Ljava/lang/Object;",
                    "(Ljava/nio/file/Path;)Ljava/lang/String;",
                )
                code.pop()
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in effects)
        assertFalse(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in effects)
    }

    @Test
    fun `invokedynamic method reference to FileChannel open and RandomAccessFile new stay conservative`(
        @TempDir tmp: Path,
    ) {
        val fcEffects =
            analyzeMain(tmp.resolve("mref-fc.jar")) { code ->
                emitMethodRef(
                    code,
                    DirectMethodHandleDesc.Kind.STATIC,
                    "java/nio/channels/FileChannel",
                    "open",
                    "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;",
                    "apply",
                    "()Ljava/util/function/BiFunction;",
                    "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;",
                    "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;",
                )
                code.pop()
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in fcEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in fcEffects)

        val rafEffects =
            analyzeMain(tmp.resolve("mref-raf.jar")) { code ->
                emitMethodRef(
                    code,
                    DirectMethodHandleDesc.Kind.CONSTRUCTOR,
                    "java/io/RandomAccessFile",
                    "<init>",
                    "(Ljava/lang/String;Ljava/lang/String;)V",
                    "apply",
                    "()Ljava/util/function/BiFunction;",
                    "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;",
                    "(Ljava/lang/String;Ljava/lang/String;)Ljava/io/RandomAccessFile;",
                )
                code.pop()
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in rafEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in rafEffects)
    }

    @Test
    fun `ldc DirectMethodHandleDesc constant for Files readString reports FS_READ`(
        @TempDir tmp: Path,
    ) {
        val effects =
            analyzeMain(tmp.resolve("ldc-mh.jar")) { code ->
                val mh =
                    MethodHandleDesc.ofMethod(
                        DirectMethodHandleDesc.Kind.STATIC,
                        ClassDesc.ofInternalName("java/nio/file/Files"),
                        "readString",
                        MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Ljava/lang/String;"),
                    )
                code.ldc(mh)
                code.pop()
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in effects)
        assertFalse(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in effects)
    }

    @Test
    fun `StandardOpenOption READ does not leak across consecutive or sibling FileChannel open calls`(
        @TempDir tmp: Path,
    ) {
        val consecutiveEffects =
            analyzeMain(tmp.resolve("fc-consecutive.jar")) { code ->
                emitFileChannelOpenWithRead(code)
                code.astore(1)
                emitFileChannelOpenWithDynamicOptions(code)
                code.pop()
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in consecutiveEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in consecutiveEffects)

        val siblingEffects =
            analyzeMain(tmp.resolve("fc-sibling.jar")) { code ->
                emitFileChannelOpenWithRead(code)
                emitFileChannelOpenWithDynamicOptions(code)
                code.pop()
                code.pop()
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in siblingEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in siblingEffects)
    }

    @Test
    fun `StandardOpenOption READ does not suppress write across branch merge or mixed varargs`(
        @TempDir tmp: Path,
    ) {
        val branchMergeEffects =
            analyzeMain(tmp.resolve("fc-branch.jar")) { code ->
                val readBranch = code.newLabel()
                val merge = code.newLabel()
                code.aconst_null()
                code.iconst_1()
                code.anewarray(ClassDesc.ofInternalName("java/nio/file/OpenOption"))
                code.dup()
                code.iconst_0()
                code.iconst_0()
                code.ifeq(readBranch)
                code.aconst_null()
                code.goto_(merge)
                code.labelBinding(readBranch)
                code.getstatic(
                    ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                    "READ",
                    ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                )
                code.labelBinding(merge)
                code.aastore()
                code.invokestatic(
                    ClassDesc.ofInternalName("java/nio/channels/FileChannel"),
                    "open",
                    MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;"),
                )
                code.pop()
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in branchMergeEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in branchMergeEffects)

        val mixedVarargsEffects =
            analyzeMain(tmp.resolve("fc-mixed.jar")) { code ->
                code.aconst_null()
                code.iconst_2()
                code.anewarray(ClassDesc.ofInternalName("java/nio/file/OpenOption"))
                code.dup()
                code.iconst_0()
                code.getstatic(
                    ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                    "READ",
                    ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                )
                code.aastore()
                code.dup()
                code.iconst_1()
                code.aconst_null()
                code.aastore()
                code.invokestatic(
                    ClassDesc.ofInternalName("java/nio/channels/FileChannel"),
                    "open",
                    MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;"),
                )
                code.pop()
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in mixedVarargsEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in mixedVarargsEffects)
    }

    @Test
    fun `clean StandardOpenOption READ varargs and Set calls remain FS_READ only`(
        @TempDir tmp: Path,
    ) {
        val varargsEffects =
            analyzeMain(tmp.resolve("fc-read-varargs.jar")) { code ->
                emitFileChannelOpenWithRead(code)
                code.pop()
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in varargsEffects)
        assertFalse(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in varargsEffects)

        val setEffects =
            analyzeMain(tmp.resolve("bc-read-set.jar")) { code ->
                code.aconst_null()
                code.getstatic(
                    ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                    "READ",
                    ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                )
                code.invokestatic(
                    ClassDesc.ofInternalName("java/util/Set"),
                    "of",
                    MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)Ljava/util/Set;"),
                    true,
                )
                code.iconst_0()
                code.anewarray(ClassDesc.ofInternalName("java/nio/file/attribute/FileAttribute"))
                code.invokestatic(
                    ClassDesc.ofInternalName("java/nio/file/Files"),
                    "newByteChannel",
                    MethodTypeDesc.ofDescriptor(
                        "(Ljava/nio/file/Path;Ljava/util/Set;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/channels/SeekableByteChannel;",
                    ),
                )
                code.pop()
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in setEffects)
        assertFalse(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in setEffects)

        val enumSetReadEffects =
            analyzeMain(tmp.resolve("bc-enumset-read.jar")) { code ->
                code.aconst_null()
                code.getstatic(
                    ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                    "READ",
                    ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                )
                code.invokestatic(
                    ClassDesc.ofInternalName("java/util/EnumSet"),
                    "of",
                    MethodTypeDesc.ofDescriptor("(Ljava/lang/Enum;)Ljava/util/EnumSet;"),
                )
                code.iconst_0()
                code.anewarray(ClassDesc.ofInternalName("java/nio/file/attribute/FileAttribute"))
                code.invokestatic(
                    ClassDesc.ofInternalName("java/nio/file/Files"),
                    "newByteChannel",
                    MethodTypeDesc.ofDescriptor(
                        "(Ljava/nio/file/Path;Ljava/util/Set;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/channels/SeekableByteChannel;",
                    ),
                )
                code.pop()
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in enumSetReadEffects)
        assertFalse(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in enumSetReadEffects)
    }

    @Test
    fun `OPEN_OPTIONS fails closed on dynamic Set element, EnumSet complementOf, and long varargs with WRITE`(
        @TempDir tmp: Path,
    ) {
        val mixedSet =
            analyzeMain(tmp.resolve("bc-set-dynamic.jar")) { code ->
                code.aconst_null()
                code.getstatic(
                    ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                    "READ",
                    ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                )
                code.aconst_null()
                code.invokestatic(
                    ClassDesc.ofInternalName("java/util/Set"),
                    "of",
                    MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;Ljava/lang/Object;)Ljava/util/Set;"),
                    true,
                )
                code.iconst_0()
                code.anewarray(ClassDesc.ofInternalName("java/nio/file/attribute/FileAttribute"))
                code.invokestatic(
                    ClassDesc.ofInternalName("java/nio/file/Files"),
                    "newByteChannel",
                    MethodTypeDesc.ofDescriptor(
                        "(Ljava/nio/file/Path;Ljava/util/Set;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/channels/SeekableByteChannel;",
                    ),
                )
                code.pop()
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in mixedSet)

        val complementSet =
            analyzeMain(tmp.resolve("bc-enumset-complement.jar")) { code ->
                code.aconst_null()
                code.getstatic(
                    ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                    "READ",
                    ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                )
                code.invokestatic(
                    ClassDesc.ofInternalName("java/util/EnumSet"),
                    "of",
                    MethodTypeDesc.ofDescriptor("(Ljava/lang/Enum;)Ljava/util/EnumSet;"),
                )
                code.invokestatic(
                    ClassDesc.ofInternalName("java/util/EnumSet"),
                    "complementOf",
                    MethodTypeDesc.ofDescriptor("(Ljava/util/EnumSet;)Ljava/util/EnumSet;"),
                )
                code.iconst_0()
                code.anewarray(ClassDesc.ofInternalName("java/nio/file/attribute/FileAttribute"))
                code.invokestatic(
                    ClassDesc.ofInternalName("java/nio/file/Files"),
                    "newByteChannel",
                    MethodTypeDesc.ofDescriptor(
                        "(Ljava/nio/file/Path;Ljava/util/Set;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/channels/SeekableByteChannel;",
                    ),
                )
                code.pop()
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in complementSet)

        val longVarargs =
            analyzeMain(tmp.resolve("fc-long-varargs.jar")) { code ->
                code.aconst_null()
                code.loadConstant(6)
                code.anewarray(ClassDesc.ofInternalName("java/nio/file/OpenOption"))
                for (slot in 0 until 6) {
                    code.dup()
                    code.loadConstant(slot)
                    val optName = if (slot == 0) "WRITE" else "READ"
                    code.getstatic(
                        ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                        optName,
                        ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                    )
                    code.aastore()
                }
                code.invokestatic(
                    ClassDesc.ofInternalName("java/nio/channels/FileChannel"),
                    "open",
                    MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;"),
                )
                code.pop()
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in longVarargs)
    }

    private fun emitFileChannelOpenWithRead(code: CodeBuilder) {
        code.aconst_null()
        code.iconst_1()
        code.anewarray(ClassDesc.ofInternalName("java/nio/file/OpenOption"))
        code.dup()
        code.iconst_0()
        code.getstatic(
            ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
            "READ",
            ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
        )
        code.aastore()
        code.invokestatic(
            ClassDesc.ofInternalName("java/nio/channels/FileChannel"),
            "open",
            MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;"),
        )
    }

    private fun emitFileChannelOpenWithDynamicOptions(code: CodeBuilder) {
        code.aconst_null()
        code.aconst_null()
        code.invokestatic(
            ClassDesc.ofInternalName("java/nio/channels/FileChannel"),
            "open",
            MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;"),
        )
    }

    private fun emitMethodRef(
        code: CodeBuilder,
        kind: DirectMethodHandleDesc.Kind,
        owner: String,
        methodName: String,
        targetDesc: String,
        samName: String,
        factoryDesc: String,
        samMethodType: String,
        instantiatedMethodType: String,
    ) {
        val bsm =
            MethodHandleDesc.ofMethod(
                DirectMethodHandleDesc.Kind.STATIC,
                ClassDesc.ofInternalName("java/lang/invoke/LambdaMetafactory"),
                "metafactory",
                MethodTypeDesc.ofDescriptor(
                    "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;" +
                        "Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;)" +
                        "Ljava/lang/invoke/CallSite;",
                ),
            )
        val targetHandle =
            MethodHandleDesc.of(
                kind,
                ClassDesc.ofInternalName(owner),
                methodName,
                targetDesc,
            )
        code.invokedynamic(
            DynamicCallSiteDesc.of(
                bsm,
                samName,
                MethodTypeDesc.ofDescriptor(factoryDesc),
                MethodTypeDesc.ofDescriptor(samMethodType),
                targetHandle,
                MethodTypeDesc.ofDescriptor(instantiatedMethodType),
            ),
        )
    }

    private fun analyzeMain(
        path: Path,
        body: (CodeBuilder) -> Unit,
    ): Set<JvmEffect> {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(path) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        body(code)
                        code.return_()
                    }
                }
            }
        return SbobGenerator.analyze(FatJarUniverse.open(jar)).processEffects
    }

    private fun emitRandomAccessFile(
        code: CodeBuilder,
        pushMode: (CodeBuilder) -> Unit,
    ) {
        code.new_(ClassDesc.ofInternalName("java/io/RandomAccessFile"))
        code.dup()
        SyntheticSpringJarBuilder.ldcString(code, "/data/db.bin")
        pushMode(code)
        code.invokespecial(
            ClassDesc.ofInternalName("java/io/RandomAccessFile"),
            "<init>",
            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;Ljava/lang/String;)V"),
        )
        code.pop()
    }

    private fun buildMrApp(
        path: Path,
        overlayVersion: Int,
        multiRelease: Boolean,
    ): Path =
        SyntheticSpringJarBuilder.buildFatJar(path) {
            if (multiRelease) {
                libEntry("mr.jar", "META-INF/MANIFEST.MF", mrManifest)
            }
            libClass("mr.jar", helper, majorVersion = 52) { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "run") { code -> code.return_() }
            }
            libEntry(
                "mr.jar",
                "META-INF/versions/$overlayVersion/$helper.class",
                SyntheticSpringJarBuilder.buildClass(helper, 65) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "run") { code ->
                        emitProcessStart(code)
                        code.return_()
                    }
                },
            )
            mainCalling(helper)
        }

    private fun SyntheticSpringJarBuilder.Spec.mainCalling(owner: String) {
        appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
            SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V", flags = ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.invokestatic(ClassDesc.ofInternalName(owner), "run", MethodTypeDesc.ofDescriptor("()V"))
                code.return_()
            }
        }
    }

    private fun emitProcessStart(code: CodeBuilder) {
        code.aconst_null()
        code.invokevirtual(
            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
            "start",
            MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
        )
        code.pop()
    }

    @Test
    fun `I1 and Minor cover classpath idx, MR origin sha256, generic Inner signature, and MethodSignature`(
        @TempDir tmp: Path,
    ) {
        val idxJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("classpath-idx.jar")) {
                rawEntry("BOOT-INF/classpath.idx", "- \"BOOT-INF/lib/b-first.jar\"\n- \"BOOT-INF/lib/a-second.jar\"\n".encodeToByteArray())
                libClass("b-first.jar", "com/dup/Shared") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "who", "()V") { code ->
                        emitProcessStart(code)
                        code.return_()
                    }
                }
                libClass("a-second.jar", "com/dup/Shared") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "who", "()V") { it.return_() }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(ClassDesc.ofInternalName("com/dup/Shared"), "who", MethodTypeDesc.ofDescriptor("()V"))
                        code.return_()
                    }
                }
            }
        val idxUniverse = FatJarUniverse.open(idxJar) as SnapshotUniverse
        assertTrue(idxUniverse.libraryOriginsByJar["b-first.jar"]?.canonicalContentSha256 != null)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in SbobGenerator.analyze(idxUniverse).processEffects)

        val extracted = LinkedHashSet<String>()
        dev.mazewall.sbob.core.internal.ClassStructureTypeExtractor.extractGenericSignatureTypes(
            "<TVAL:Ljava/lang/Object;>(Lcom/acme/Outer<TTVAL;>.Inner;)V",
            extracted,
        )
        assertTrue("com/acme/Outer" in extracted)
        assertTrue("com/acme/Outer\$Inner" in extracted)
        assertFalse("VAL" in extracted)

        org.junit.jupiter.api.Assertions
            .assertThrows(IllegalArgumentException::class.java) { MethodSignature.parse("com/acme/A#m(") }
        org.junit.jupiter.api.Assertions
            .assertThrows(IllegalArgumentException::class.java) { MethodSignature.parse("com/acme/A#m()") }
        assertNull(MethodSignature.parseOrNull("com/acme/A#m()"))
    }
}
