package consumer.portal;

import io.mazewall.portal.PortalBlob;
import io.mazewall.portal.processor.PortalContract;

@PortalContract
public interface DigestContract {
    String sha256Hex(DigestRequest request, PortalBlob payload);
}
