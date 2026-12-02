package fixture;

import io.mazewall.portal.Capability;
import java.io.IOException;

public interface Digest {
    byte[] sha256(byte[] input);

    byte[] sha256Nested(Envelope input);

    Envelope echoNested(Envelope input);

    long warmCache(byte[] seed);

    byte[] sha256File(Capability.ReadFd input);

    void reject() throws IOException;

    boolean canReadAuditFixture(String path) throws IOException;

    void denyWithoutKernelAccess(String path) throws IOException;

    record Envelope(Payload payload) {}

    record Payload(byte[] content) {}
}
