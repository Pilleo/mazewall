package fixture;

import dev.mazewall.portal.Capability;
import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public final class DigestWorker implements Digest {
    private static final int BENCHMARK_CACHE_BYTES = 256 * 1024;
    private byte[] benchmarkCache;
    @Override
    public byte[] sha256(byte[] input) {
        return digest().digest(input);
    }

    @Override
    public byte[] sha256Nested(Envelope input) {
        return sha256(input.payload().content());
    }

    @Override
    public Envelope echoNested(Envelope input) {
        return input;
    }

    @Override
    public long warmCache(byte[] seed) {
        if (seed.length == 0) throw new IllegalArgumentException("cache seed must not be empty");
        if (benchmarkCache == null) {
            benchmarkCache = new byte[BENCHMARK_CACHE_BYTES];
            for (int i = 0; i < benchmarkCache.length; i++) benchmarkCache[i] = seed[i % seed.length];
        }
        return ProcessHandle.current().pid();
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

    @Override
    public byte[] sha256ScopedFile(Capability.ReadFd input) {
        return sha256File(input);
    }

    @Override
    public byte[] sha256ArchiveFile(Capability.ReadFd input) {
        return sha256File(input);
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

    @Override
    public void denyWithoutKernelAccess(String path) throws IOException {
        throw new java.nio.file.AccessDeniedException(path);
    }

    @Override
    public boolean canReadAuditFixture(String path) throws IOException {
        try (var stream = Files.newInputStream(Path.of(path))) {
            stream.read();
            return true;
        } catch (AccessDeniedException denied) {
            return false;
        }
    }
}
