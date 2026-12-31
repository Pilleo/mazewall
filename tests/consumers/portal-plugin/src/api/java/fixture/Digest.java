package fixture;

import dev.mazewall.portal.Capability;
import dev.mazewall.portal.PortalGrantFrom;
import java.io.IOException;

public interface Digest {
    byte[] sha256(byte[] input);

    byte[] sha256Nested(Envelope input);

    Envelope echoNested(Envelope input);

    long warmCache(byte[] seed);

    byte[] sha256File(Capability.ReadFd input);

    byte[] sha256ScopedFile(@PortalGrantFrom(root = "inputs") Capability.ReadFd input);

    byte[] sha256ArchiveFile(@PortalGrantFrom(root = "archive") Capability.ReadFd input);

    void reject() throws IOException;

    boolean canReadAuditFixture(String path) throws IOException;

    void denyWithoutKernelAccess(String path) throws IOException;

    record Envelope(Payload payload) {}

    record Payload(byte[] content) {}
}
