package dev.mazewall.portal.codegen

import dev.mazewall.portal.codegen.testapi.OutboundBlobService
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import java.util.concurrent.TimeUnit
import kotlin.io.path.appendText
import kotlin.io.path.createDirectories
import kotlin.io.path.writeText

@Tag("portal-testkit")
class PortalOutboundBlobFunctionalTest : PortalCodegenFunctionalTestBase() {
    @Timeout(value = 5, unit = TimeUnit.MINUTES)
    @Test
    fun `generated outbound PortalBlob host stub and worker dispatcher compile and round trip end to end`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(apiJar, listOf(OutboundBlobService::class.java.name), compileGenerated = true)
        projectDir.resolve("src/portalWorker/kotlin/fixture/Main.kt").writeText("package fixture\n")
        projectDir.resolve("build.gradle.kts").appendText(
            """

            sourceSets["test"].compileClasspath += sourceSets["portalWorker"].output
            sourceSets["test"].runtimeClasspath += sourceSets["portalWorker"].output
            tasks.register<JavaExec>("outboundBlobRoundTrip") {
                dependsOn("testClasses", "portalWorkerClasses")
                classpath = sourceSets["test"].runtimeClasspath
                mainClass.set("fixture.OutboundBlobMainKt")
            }
            """.trimIndent() + "\n",
        )
        val testMain = projectDir.resolve("src/test/kotlin/fixture/OutboundBlobMain.kt")
        testMain.parent.createDirectories()
        testMain.writeText(
            """
            @file:OptIn(
                dev.mazewall.enforcer.api.MazewallExperimental::class,
                dev.mazewall.platform.lifecycle.MazewallInternal::class,
            )
            package fixture
            import dev.mazewall.portal.Capability
            import dev.mazewall.portal.PortalBlob
            import dev.mazewall.portal.codegen.testapi.OutboundBlobService
            import dev.mazewall.portal.codegen.testapi.OutboundBlobServicePortalDispatcher
            import dev.mazewall.portal.codegen.testapi.OutboundBlobServicePortalStub
            import dev.mazewall.portal.spi.schema.RuntimePortalSynthesizer
            import dev.mazewall.portal.wire.PortalAuxiliaryDescriptors
            import dev.mazewall.portal.wire.PortalMethod
            import dev.mazewall.portal.wire.PortalRequestWriter
            import dev.mazewall.portal.wire.PortalWireBroker
            import dev.mazewall.portal.wire.drainAuxiliaryDescriptors
            import dev.mazewall.portal.wire.withAuxiliaryFdBudget
            import java.io.ByteArrayInputStream
            import java.util.Locale

            fun main() {
                val isLinux = System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")
                val impl = object : OutboundBlobService {
                    override fun produce(size: Int): PortalBlob {
                        val bytes = ByteArray(size) { ((it * 29) xor (it ushr 7)).toByte() }
                        return PortalBlob.fromStream(ByteArrayInputStream(bytes), size.toLong())
                    }
                    override fun echo(input: PortalBlob): PortalBlob {
                        val data = input.asInputStream().use { it.readAllBytes() }
                        val flipped = ByteArray(data.size) { i -> (data[i].toInt() xor 0x3C).toByte() }
                        return PortalBlob.fromBytes(flipped)
                    }
                    override fun withGrant(tag: String, fd: Capability.ReadFd): PortalBlob =
                        PortalBlob.fromBytes(tag.encodeToByteArray())
                }
                val broker = object : PortalWireBroker {
                    override fun <T> invokeValidated(
                        method: PortalMethod,
                        payload: ByteArray,
                        vararg granted: Capability.ReadFd,
                        decodeReply: (ByteArray) -> T,
                    ): T = error("unused")

                    override fun <T> invokeEncoded(
                        method: PortalMethod,
                        vararg granted: Capability.ReadFd,
                        encode: (PortalRequestWriter) -> Unit,
                        decodeReply: (ByteArray) -> T,
                    ): T = error("unused")

                    override fun <T> invokeReconstructed(
                        method: PortalMethod,
                        vararg granted: Capability.ReadFd,
                        encode: ((PortalRequestWriter) -> Unit)?,
                        decodeReply: (ByteArray) -> (() -> T),
                    ): T = error("unused")

                    override fun invokeOutboundBlob(
                        method: PortalMethod,
                        vararg granted: Capability.ReadFd,
                        encode: ((PortalRequestWriter) -> Unit)?,
                        maxBulkOutputBytes: Long,
                    ): PortalBlob {
                        val generated = method as PortalMethod.Generated
                        val writer = PortalRequestWriter().withAuxiliaryFdBudget(if (isLinux) 3 else 0)
                        encode?.invoke(writer)
                        val aux = writer.drainAuxiliaryDescriptors()
                        val payload = writer.toByteArray()
                        if (!isLinux) {
                            val scope = PortalAuxiliaryDescriptors.openWorkerScope(supportsFdTransfer = false)
                            val reply = try {
                                PortalAuxiliaryDescriptors.withScope(scope) {
                                    OutboundBlobServicePortalDispatcher.handle(impl, generated, payload, granted.toList())
                                }
                            } finally {
                                scope.close()
                                PortalAuxiliaryDescriptors.closeTemporary(aux)
                            }
                            return RuntimePortalSynthesizer.wrapInlineBlobForLoopback(reply, maxBulkOutputBytes)
                        }
                        return RuntimePortalSynthesizer.openOutboundMemfdForLoopback().use { outbound ->
                            val workerGrants = ArrayList<Capability.ReadFd>(granted.size + aux.size + 1)
                            try {
                                aux.forEach { workerGrants.add(RuntimePortalSynthesizer.duplicateBlobForLoopback(it.blob)) }
                                workerGrants.add(outbound.duplicateWorkerSlot())
                                val scope = PortalAuxiliaryDescriptors.openWorkerScope(supportsFdTransfer = true)
                                val reply = try {
                                    PortalAuxiliaryDescriptors.withScope(scope) {
                                        OutboundBlobServicePortalDispatcher.handle(impl, generated, payload, workerGrants)
                                    }
                                } finally {
                                    scope.close()
                                }
                                outbound.seal(reply, maxBulkOutputBytes)
                            } finally {
                                Capability.closeAll(workerGrants)
                                PortalAuxiliaryDescriptors.closeTemporary(aux)
                            }
                        }
                    }
                }
                val stub: OutboundBlobService = OutboundBlobServicePortalStub(broker)
                val size = if (isLinux) 9 * 1024 * 1024 else 4096
                stub.produce(size).use { blob ->
                    check(blob.sizeBytes == size.toLong())
                    val buf = blob.asReadOnlyByteBuffer()
                    check(buf.get(0) == (((0 * 29) xor 0).toByte()))
                    val last = size - 1
                    check(buf.get(last) == (((last * 29) xor (last ushr 7)).toByte()))
                }
                val raw = "codegen-outbound-blob-functional".encodeToByteArray()
                PortalBlob.fromBytes(raw).use { input ->
                    stub.echo(input).use { output ->
                        val actual = output.asInputStream().use { it.readAllBytes() }
                        val expected = ByteArray(raw.size) { i -> (raw[i].toInt() xor 0x3C).toByte() }
                        check(actual.contentEquals(expected))
                    }
                }
                println("CODEGEN_OUTBOUND_BLOB_OK")
            }
            """.trimIndent(),
        )

        val result = runner("outboundBlobRoundTrip").build()
        assertBuilt(result, ":compileKotlin")
        assertBuilt(result, ":compilePortalWorkerKotlin")
        assertTrue(result.output.contains("CODEGEN_OUTBOUND_BLOB_OK"), result.output)
    }
}
