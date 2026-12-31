package dev.mazewall.portal.codegen

import dev.mazewall.portal.codegen.testapi.BinaryAndCollectionService
import dev.mazewall.portal.codegen.testapi.NullableService
import dev.mazewall.portal.codegen.testapi.SampleFd
import dev.mazewall.portal.codegen.testapi.SampleGeom
import dev.mazewall.portal.codegen.testapi.SampleGreeter
import dev.mazewall.portal.codegen.testapi.SnapshotStream
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.io.IOException
import java.math.BigDecimal
import java.time.Instant
import java.util.UUID
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class PortalWireSchemaTest {
    @ParameterizedTest(name = "describe covers shapes and worker toggle ({0})")
    @MethodSource("schemaCases")
    fun `describe emits expected shapes and toggles workerDispatcher line`(
        label: String,
        contract: Class<*>,
        expectedTokens: List<String>,
    ) {
        val schema = ResolvedPortalContract.compile(contract)
        val withWorker = PortalWireSchema.describe(schema, workerEnabled = true)
        val withoutWorker = PortalWireSchema.describe(schema, workerEnabled = false)

        assertTrue(withWorker.contains("workerDispatcher="), "$label: missing workerDispatcher")
        assertFalse(withoutWorker.contains("workerDispatcher="), "$label: unexpected workerDispatcher")
        expectedTokens.forEach { token ->
            assertTrue(withWorker.contains(token), "$label: missing token '$token' in:\n$withWorker")
        }
    }

    @Test
    fun `fingerprint is deterministic sha256 and varies across distinct contracts`() {
        val greeterSchema = ResolvedPortalContract.compile(SampleGreeter::class.java)
        val first = PortalWireSchema.fingerprint(greeterSchema)
        val second = PortalWireSchema.fingerprint(greeterSchema)
        assertEquals(first, second)
        assertTrue(first.matches(Regex("sha256:[0-9a-f]{64}")), first)

        val richFingerprint = PortalWireSchema.fingerprint(ResolvedPortalContract.compile(RichWireService::class.java))
        val fdFingerprint = PortalWireSchema.fingerprint(ResolvedPortalContract.compile(SampleFd::class.java))
        assertNotEquals(first, richFingerprint)
        assertNotEquals(first, fdFingerprint)
    }

    enum class WireMode {
        FAST,
        SAFE,
    }

    interface RichWireService {
        @Throws(IOException::class)
        fun process(
            mode: WireMode,
            id: UUID,
            at: Instant,
            amount: BigDecimal,
            items: List<String>,
            labels: Map<String, Int>,
        )
    }

    private companion object {
        @JvmStatic
        fun schemaCases(): Stream<Arguments> =
            Stream.of(
                Arguments.of("greeter", SampleGreeter::class.java, listOf("shape=StringT", "capabilitySlots=0")),
                Arguments.of("fd", SampleFd::class.java, listOf("shape=ReadFd", "capabilitySlots=1")),
                Arguments.of("geom", SampleGeom::class.java, listOf("shape=RecordT")),
                Arguments.of("snapshot", SnapshotStream::class.java, listOf("shape=InputSnapshot nullable=false maxBytes=64")),
                Arguments.of("nullable", NullableService::class.java, listOf("nullable=true")),
                Arguments.of("collections", BinaryAndCollectionService::class.java, listOf("shape=ListT", "shape=MapT")),
                Arguments.of(
                    "rich",
                    RichWireService::class.java,
                    listOf("shape=EnumT", "shape=UuidT", "shape=InstantT", "shape=BigDecimalT", "shape=ListT", "shape=MapT", "shape=UnitT"),
                ),
            )
    }
}
