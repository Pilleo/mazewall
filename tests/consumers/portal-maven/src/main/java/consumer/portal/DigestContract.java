package consumer.portal;

import dev.mazewall.portal.PortalBlob;
import dev.mazewall.portal.processor.PortalContract;

@PortalContract
public interface DigestContract {
    String sha256Hex(DigestRequest request, PortalBlob payload);
}
