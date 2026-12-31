@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class, dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.spi.schema

import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import unit.outbound.ByteArrayReturnContract
import unit.outbound.DirectOutboundBlobContract
import unit.outbound.DtoBlobContract
import unit.outbound.ListBlobContract
import unit.outbound.MapBlobContract
import unit.outbound.NullableBlobContract
import unit.outbound.OptionalBlobContract
import unit.outbound.SetBlobContract
import unit.outbound.TooManyDescriptorsWithOutboundBlobContract
import kotlin.test.assertFailsWith

internal class OutboundBlobSchemaTest {
    @Test
    fun `accepts direct PortalBlob return and hashes OUTBOUND_BLOB into schema fingerprint`() {
        assertEquals(
            Kind.Blob,
            BoundaryTypes.kindOfResult(PortalBlob::class.java, BoundaryTypes.PathContext.returnType("Svc", "produce")),
        )
        assertFailsWith<IllegalArgumentException> {
            BoundaryTypes.kindOfValue(PortalBlob::class.java)
        }

        val schema = RuntimeSchemaCompiler.compile(DirectOutboundBlobContract::class.java)
        assertEquals(2, schema.methods.size)
        assertTrue(schema.methods.all { it.replyKind is Kind.Blob })

        val described = PortalWireSchema.describe(schema.descriptor, workerEnabled = true)
        assertTrue(described.contains("return shape=Blob nullable=false"), described)

        val byteSchema = RuntimeSchemaCompiler.compile(ByteArrayReturnContract::class.java)
        assertNotEquals(schema.fingerprint, byteSchema.fingerprint)
    }

    @Test
    fun `rejects nested nullable and FD-budget-exceeding outbound PortalBlob contracts`() {
        for (contract in listOf(
            DtoBlobContract::class.java,
            ListBlobContract::class.java,
            SetBlobContract::class.java,
            MapBlobContract::class.java,
            OptionalBlobContract::class.java,
            NullableBlobContract::class.java,
        )) {
            assertFailsWith<IllegalArgumentException>("Expected rejection for ${contract.simpleName}") {
                RuntimeSchemaCompiler.compile(contract)
            }
        }

        assertEquals(8, PortalFrame.MAX_FDS)
        val fdFailure =
            assertFailsWith<IllegalArgumentException> {
                RuntimeSchemaCompiler.compile(TooManyDescriptorsWithOutboundBlobContract::class.java)
            }
        assertTrue(fdFailure.message.orEmpty().contains("${PortalFrame.MAX_FDS}"), fdFailure.message)
    }
}
