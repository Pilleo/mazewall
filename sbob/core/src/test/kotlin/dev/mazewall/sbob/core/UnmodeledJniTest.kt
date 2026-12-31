package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.EscapeKind
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobWaivers
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Path
import java.time.LocalDate

class UnmodeledJniTest {
    @Test
    fun `rejects unmodeled ACC_NATIVE method with exit code 15 and allows JNI_NATIVE_SUMMARY waiver`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("jni-app.jar")) {
                appClass("com/acme/orders/NativeCrypto") { cb ->
                    SyntheticSpringJarBuilder.addNativeMethod(cb, "hashNative", "()V")
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("com/acme/orders/NativeCrypto"),
                            "hashNative",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
            }

        val ex = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(jar))
        }
        assertEquals(ExitCode.ERR_UNMODELED_NATIVE_METHOD, ex.exitCode)
        assertTrue(ex.witnessChain.isNotEmpty())

        val waivers =
            SbobWaivers(
                waivers = listOf(
                    SbobWaivers.WaiverEntry(
                        id = "W-JNI-CRYPTO",
                        caller = "com/acme/orders/NativeCrypto#hashNative()V",
                        escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
                        declaredEffects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                        justification = "Audited native HSM PKCS11 bridge",
                    ),
                ),
            )
        val result = SbobGenerator.analyze(
            FatJarUniverse.open(jar),
            GeneratorOptions(waivers = waivers, referenceDateUtc = LocalDate.of(2026, 12, 17)),
        )
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in result.processEffects)
        assertEquals(
            "W-JNI-CRYPTO",
            result.jvmProfile.audit.appliedWaivers
            .single()
            .id,
        )
    }

    @Test
    fun `fails closed on duplicate equal-specificity wildcard JNI_NATIVE_SUMMARY waivers`() {
        val waivers =
            SbobWaivers(
                waivers =
                    listOf(
                        SbobWaivers.WaiverEntry(
                            id = "W-JNI-DUP-1",
                            caller = "com/acme/native/**",
                            escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
                            declaredEffects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                            justification = "First duplicate wildcard",
                        ),
                        SbobWaivers.WaiverEntry(
                            id = "W-JNI-DUP-2",
                            caller = "com/acme/native/**",
                            escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
                            declaredEffects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            justification = "Second duplicate wildcard",
                        ),
                    ),
            )
        val ex =
            assertThrows(SbobFailureException::class.java) {
                dev.mazewall.sbob.core.internal.JniLibraryCatalog
                    .resolveWaiver("com/acme/native/Bridge#call()V", waivers)
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        assertTrue(ex.message.orEmpty().contains("Ambiguous duplicate"))
    }
}
