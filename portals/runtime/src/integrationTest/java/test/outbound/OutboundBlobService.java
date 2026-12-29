package test.outbound;

import io.mazewall.portal.PortalBlob;

public interface OutboundBlobService {
    PortalBlob produceBytes(int size, int seed);

    PortalBlob produceStream(int size, int seed);

    PortalBlob echoBlob(PortalBlob input);

    String checkMemfdDenied();
}
