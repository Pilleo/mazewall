@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class, dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.codegen

import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.Optional
import kotlin.test.assertFailsWith

internal class PortalOutboundBlobCodegenTest {
    public interface OutboundBlobContract {
        public fun produce(size: Int): PortalBlob

        public fun echo(input: PortalBlob): PortalBlob

        public fun withGrant(
            tag: String,
            fd: Capability.ReadFd,
        ): PortalBlob
    }

    public interface ByteArrayReturnContract {
        public fun produce(size: Int): ByteArray
    }

    public data class BlobHolderDto(
        public val blob: PortalBlob,
    )

    public interface NestedDtoBlobContract {
        public fun bad(): BlobHolderDto
    }

    public interface ListBlobContract {
        public fun bad(): List<PortalBlob>
    }

    public interface SetBlobContract {
        public fun bad(): Set<PortalBlob>
    }

    public interface MapBlobContract {
        public fun bad(): Map<String, PortalBlob>
    }

    public interface OptionalBlobContract {
        public fun bad(): Optional<PortalBlob>
    }

    public interface NullableBlobContract {
        public fun bad(): PortalBlob?
    }

    @Test
    fun `generates invokeOutboundBlob host stub and outbound slot worker dispatcher with OUTBOUND_BLOB fingerprint`() {
        val outboundSchema = ResolvedPortalContract.compile(OutboundBlobContract::class.java)
        val byteArraySchema = ResolvedPortalContract.compile(ByteArrayReturnContract::class.java)
        val generated = PortalStubGenerator.generate(outboundSchema)
        val stubSource = generated.hostStub.toString()
        val dispatcherSource = generated.workerDispatcher.toString()

        assertTrue(stubSource.contains("broker.invokeOutboundBlob("), stubSource)
        assertFalse(stubSource.contains("PRODUCE_OPERATION"), "outbound PortalBlob should skip *_OPERATION:\n$stubSource")
        assertTrue(dispatcherSource.contains("consumeOutboundBlobSlot"), dispatcherSource)
        assertTrue(dispatcherSource.contains("encodeOutboundBlob"), dispatcherSource)

        assertNotEquals(
            PortalWireSchema.fingerprint(outboundSchema),
            PortalWireSchema.fingerprint(byteArraySchema),
        )
        assertTrue(
            PortalWireSchema.describe(outboundSchema, workerEnabled = true).contains("return shape=Blob nullable=false"),
            PortalWireSchema.describe(outboundSchema, workerEnabled = true),
        )
    }

    @Test
    fun `rejects nested PortalBlob in DTOs collections maps optionals and nullable returns`() {
        for (contract in listOf(
            NestedDtoBlobContract::class.java,
            ListBlobContract::class.java,
            SetBlobContract::class.java,
            MapBlobContract::class.java,
            OptionalBlobContract::class.java,
            NullableBlobContract::class.java,
        )) {
            assertFailsWith<IllegalArgumentException>("Expected rejection for ${contract.simpleName}") {
                PortalStubGenerator.generate(contract)
            }
        }
    }
}
