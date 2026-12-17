package io.mazewall.sbob.core

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.LandlockTsyncPolicy
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.TriggerType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Path

class EdgeCasesAndCoverageTest {
    @Test
    fun `rejects Spring Boot 3 with exit code 13 and invalid JDK home with exit code 11`(
        @TempDir tmp: Path,
    ) {
        val boot3Jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("boot3.jar")) {
                springBootVersion = "3.4.5"
            }
        val exBoot3 = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(boot3Jar))
        }
        assertEquals(ExitCode.ERR_UNSUPPORTED_SPRING_BOOT, exBoot3.exitCode)

        val validJar = SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("valid.jar")) {}
        val exJdk = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(
                FatJarUniverse.open(validJar),
                GeneratorOptions(targetJdkHome = tmp.resolve("missing-jdk")),
            )
        }
        assertEquals(ExitCode.ERR_INVALID_JDK_IMAGE, exJdk.exitCode)
    }

    @Test
    fun `handles message listeners TLS jlink module closure and write ByteChannel options`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("listener-tls.jar")) {
                appClass("com/acme/orders/OrderListener") { cb ->
                    val kafkaAnn = SyntheticSpringJarBuilder.annotation("org/springframework/kafka/annotation/KafkaListener")
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "onOrder", "()V", visibleAnnotations = listOf(kafkaAnn)) { code ->
                        code.getstatic(
                            ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                            "WRITE",
                            ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                        )
                        code.pop()
                        code.aconst_null()
                        code.aconst_null()
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/nio/channels/FileChannel"),
                            "open",
                            MethodTypeDesc.ofDescriptor(
                                "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;",
                            ),
                        )
                        code.pop()
                        code.invokestatic(
                            ClassDesc.ofInternalName("javax/net/ssl/SSLContext"),
                            "getDefault",
                            MethodTypeDesc.ofDescriptor("()Ljavax/net/ssl/SSLContext;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
                resource(
                    "BOOT-INF/classes/META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports",
                    "# comment\ncom.acme.orders.OrderListener\n",
                )
            }

        val res =
            SbobGenerator.analyze(
                FatJarUniverse.open(jar, PackagingLayout.EXTRACTED_LAUNCHER),
                GeneratorOptions(
                    packagingLayout = PackagingLayout.EXTRACTED_LAUNCHER,
                    assertVendor = true,
                    landlockTsyncPolicy = LandlockTsyncPolicy.ALWAYS_REQUIRE_ABI_V8_TSYNC,
                ),
            )

        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in res.processEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in res.processEffects)
        assertTrue("jdk.crypto.ec" in res.jvmProfile.jdkModules.jlinkModules)
        assertTrue("java.instrument" in res.jvmProfile.jdkModules.jlinkModules)
        assertEquals("User", res.baseProfile.metadata.annotations["sbob/managed-by"])
        val mq = res.jvmProfile.scopedEntrypoints.single { it.triggerType == TriggerType.MESSAGE_LISTENER }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in mq.handlerEffects)
    }
}
