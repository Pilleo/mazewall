package fixture;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public final class DigestWorker implements Digest {
    @Override
    public byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (NoSuchAlgorithmException missing) {
            throw new IllegalStateException("SHA-256 unavailable in the worker", missing);
        }
    }
}
