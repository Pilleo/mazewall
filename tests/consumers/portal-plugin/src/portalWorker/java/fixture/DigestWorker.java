package fixture;

import io.mazewall.portal.Capability;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public final class DigestWorker implements Digest {
    @Override
    public byte[] sha256(byte[] input) {
        return digest().digest(input);
    }

    @Override
    public byte[] sha256Nested(Envelope input) {
        return sha256(input.payload().content());
    }

    @Override
    public byte[] sha256File(Capability.ReadFd input) {
        var digest = digest();
        var buffer = new byte[8192];
        for (int count; (count = input.read(buffer)) != 0; ) {
            digest.update(buffer, 0, count);
        }
        return digest.digest();
    }

    private static MessageDigest digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException missing) {
            throw new IllegalStateException("SHA-256 unavailable in the worker", missing);
        }
    }

    @Override
    public void reject() throws IOException {
        throw new IOException("fixture rejection");
    }
}
