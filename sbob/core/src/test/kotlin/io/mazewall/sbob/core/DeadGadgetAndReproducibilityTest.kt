package io.mazewall.sbob.core

import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.RuntimeProfileCodec
import io.mazewall.sbob.schema.Sha256
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Files
import java.nio.file.Path

class DeadGadgetAndReproducibilityTest {
    @Test
    fun `prunes unreachable ProcessBuilder gadget and distinguishes read vs write byte channels`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("repro.jar")) {
                appClass("com/acme/orders/DeadExecGadget") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "spawnShell") { code ->
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                            "start",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
                val ctrl = "com/acme/orders/ReadOnlyController"
                appClass(ctrl) { cb ->
                    val ann = SyntheticSpringJarBuilder.annotation("org/springframework/web/bind/annotation/GetMapping")
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "readChannel", "()V", visibleAnnotations = listOf(ann)) { code ->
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
                            ClassDesc.ofInternalName("java/nio/file/Files"),
                            "newByteChannel",
                            MethodTypeDesc.ofDescriptor(
                                "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/SeekableByteChannel;",
                            ),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }

        val result = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertFalse("com/acme/orders/DeadExecGadget" in result.callGraph.reachableClasses)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in result.jvmProfile.processEffects.absentAndDenied)
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in result.processEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in result.jvmProfile.processEffects.absentAndDenied)
    }

    @Test
    fun `sealed Fat JAR and YAMLs are byte identical across builds when appliedWaivers is empty`(
        @TempDir tmp: Path,
    ) {
        val inputJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("deterministic-in.jar")) {
                resource(
                    "BOOT-INF/classes/logback-spring.xml",
                    "<configuration><appender name=\"FILE\" class=\"ch.qos.logback.core.FileAppender\"/></configuration>",
                )
            }

        val sealedOne = tmp.resolve("sealed-1.jar")
        val sealedTwo = tmp.resolve("sealed-2.jar")

        val resOne = JarSealer.sealFatJar(inputJar, sealedOne, GeneratorOptions(containerJarPath = "/app/app.jar"))
        val resTwo = JarSealer.sealFatJar(inputJar, sealedTwo, GeneratorOptions(containerJarPath = "/app/app.jar"))

        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in resOne.processEffects)
        assertNull(resOne.jvmProfile.audit.referenceDateUtc)
        assertEquals(resOne.canonicalContentSha256, resTwo.canonicalContentSha256)
        assertEquals(resOne.jvmProfile.toYaml(), resTwo.jvmProfile.toYaml())
        assertEquals(RuntimeProfileCodec.toYaml(resOne.baseProfile), RuntimeProfileCodec.toYaml(resTwo.baseProfile))
        assertEquals(Sha256.hex(Files.readAllBytes(sealedOne)), Sha256.hex(Files.readAllBytes(sealedTwo)))
    }
}
