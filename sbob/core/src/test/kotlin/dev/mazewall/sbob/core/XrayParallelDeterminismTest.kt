package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.XrayArtifactAnalyzer
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class XrayParallelDeterminismTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `resolveWorkerCount bounds auto workers and keeps small scans inline`() {
        assertEquals(1, XrayArtifactAnalyzer.resolveWorkerCount(requestedParallelism = 0, unitCount = 3, availableProcessors = 8))
        assertEquals(1, XrayArtifactAnalyzer.resolveWorkerCount(requestedParallelism = 4, unitCount = 3, availableProcessors = 8))
        assertEquals(4, XrayArtifactAnalyzer.resolveWorkerCount(requestedParallelism = 0, unitCount = 10, availableProcessors = 16))
        assertEquals(2, XrayArtifactAnalyzer.resolveWorkerCount(requestedParallelism = 0, unitCount = 10, availableProcessors = 2))
        assertEquals(6, XrayArtifactAnalyzer.resolveWorkerCount(requestedParallelism = 6, unitCount = 10, availableProcessors = 2))
        assertEquals(1, XrayArtifactAnalyzer.resolveWorkerCount(requestedParallelism = 1, unitCount = 10, availableProcessors = 8))
        assertEquals(5, XrayArtifactAnalyzer.resolveWorkerCount(requestedParallelism = 12, unitCount = 5, availableProcessors = 8))
    }

    @Test
    fun `negative parallelism fails closed with ERR_INVALID_CONFIGURATION`() {
        val jar = tempDir.resolve("single.jar")
        writeJar(jar, mapOf("com/acme/A.class" to buildClass("com/acme/A", withExec = false, withEnv = false, peerClass = null)))
        val ex =
            assertThrows<SbobFailureException> {
                DependencyXrayScanner.scanJar(jar, DependencyXrayOptions(parallelism = -1))
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
    }

    @Test
    fun `parallelism 1, 4, and auto produce byte-identical JSON reports across multi-JAR fixture`() {
        val jars =
            (0 until 10).map { idx ->
                val jarPath = tempDir.resolve("lib-$idx.jar")
                val pkg = "com/acme/lib$idx"
                val peer = if (idx > 0) "com/acme/lib${idx - 1}/Service" else null
                val entries =
                    LinkedHashMap<String, ByteArray>().apply {
                        put(
                            "META-INF/maven/com.acme/lib-$idx/pom.properties",
                            "groupId=com.acme\nartifactId=lib-$idx\nversion=1.0.$idx\n".toByteArray(StandardCharsets.UTF_8),
                        )
                        put(
                            "$pkg/Service.class",
                            buildClass("$pkg/Service", withExec = idx % 2 == 0, withEnv = idx % 3 == 0, peerClass = peer),
                        )
                    }
                if (idx == 5) {
                    entries["META-INF/native/libsample.so"] = byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())
                }
                writeJar(jarPath, entries)
                jarPath
            }

        val sequential = DependencyXrayScanner.scanFiles(jars, "parallel-determinism", DependencyXrayOptions(parallelism = 1))
        val seqJson = sequential.toJson()
        val parallel4 = DependencyXrayScanner.scanFiles(jars, "parallel-determinism", DependencyXrayOptions(parallelism = 4))
        val auto = DependencyXrayScanner.scanFiles(jars, "parallel-determinism", DependencyXrayOptions(parallelism = 0))

        assertEquals(10, sequential.artifacts.size)
        assertTrue(sequential.artifacts.any { it.riskFlags.contains(XrayRiskFlag.ENV_AND_EXEC_PAIR) })
        assertEquals(seqJson, parallel4.toJson())
        assertEquals(seqJson, auto.toJson())
    }

    private fun buildClass(
        internalName: String,
        withExec: Boolean,
        withEnv: Boolean,
        peerClass: String?,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("work", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                if (withEnv) {
                    code.ldc(code.constantPool().stringEntry("SECRET_TOKEN"))
                    code.invokestatic(
                        ClassDesc.of("java.lang.System"),
                        "getenv",
                        MethodTypeDesc.of(ConstantDescs.CD_String, ConstantDescs.CD_String),
                    )
                    code.pop()
                }
                if (withExec) {
                    code.invokestatic(
                        ClassDesc.of("java.lang.Runtime"),
                        "getRuntime",
                        MethodTypeDesc.of(ClassDesc.of("java.lang.Runtime")),
                    )
                    code.ldc(code.constantPool().stringEntry("true"))
                    code.invokevirtual(
                        ClassDesc.of("java.lang.Runtime"),
                        "exec",
                        MethodTypeDesc.of(ClassDesc.of("java.lang.Process"), ConstantDescs.CD_String),
                    )
                    code.pop()
                }
                if (peerClass != null) {
                    code.invokestatic(ClassDesc.ofInternalName(peerClass), "work", ConstantDescs.MTD_void)
                }
                code.return_()
            }
        }

    private fun writeJar(
        target: Path,
        entries: Map<String, ByteArray>,
    ) {
        ZipOutputStream(Files.newOutputStream(target)).use { zos ->
            for ((name, bytes) in entries) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
    }
}
