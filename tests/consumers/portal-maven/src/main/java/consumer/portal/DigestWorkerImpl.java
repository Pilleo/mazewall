package consumer.portal;

import dev.mazewall.portal.PortalBlob;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

public final class DigestWorkerImpl implements DigestContract {
    public DigestWorkerImpl() {}

    @Override
    public String sha256Hex(DigestRequest request, PortalBlob payload) {
        try (InputStream in = payload.asInputStream()) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[4_096];
            int n;
            while ((n = in.read(buf)) >= 0) {
                md.update(buf, 0, n);
            }
            return request.label() + ":" + HexFormat.of().formatHex(md.digest());
        } catch (IOException | NoSuchAlgorithmException failure) {
            throw new IllegalStateException("digest failed", failure);
        }
    }
}
