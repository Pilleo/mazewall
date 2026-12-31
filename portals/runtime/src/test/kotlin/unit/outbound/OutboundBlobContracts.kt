@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package unit.outbound

import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import java.util.Optional

public interface DirectOutboundBlobContract {
    public fun produce(size: Int): PortalBlob

    public fun echo(
        input: PortalBlob,
        fd: Capability.ReadFd,
    ): PortalBlob
}

public interface ByteArrayReturnContract {
    public fun produce(size: Int): ByteArray
}

public data class NestedBlobDto(
    public val blob: PortalBlob,
)

public interface DtoBlobContract {
    public fun bad(): NestedBlobDto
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

public interface TooManyDescriptorsWithOutboundBlobContract {
    @Suppress("LongParameterList")
    public fun tooMany(
        b1: PortalBlob,
        b2: PortalBlob,
        b3: PortalBlob,
        b4: PortalBlob,
        b5: PortalBlob,
        b6: PortalBlob,
        b7: PortalBlob,
        b8: PortalBlob,
    ): PortalBlob
}
