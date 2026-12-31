package demo.portal.parser;

import dev.mazewall.portal.PortalBlob;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.Locale;
import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;

/**
 * Sandboxed worker implementation of {@link DocumentParser}.
 *
 * <p>Demonstrates:
 * <ul>
 *   <li>Normal parsing via {@code ImageIO} using a private {@code PortalScratchPolicy.EphemeralDir}.
 *   <li>Synthetic fault triggers ({@code MAZEWALL-CRASH-DEMO}, {@code MAZEWALL-TIMEOUT-DEMO},
 *       {@code MAZEWALL-ESCAPE-DEMO}) that prove crash recovery, monotonic timeout retirement,
 *       and Landlock/Seccomp denial of host filesystem reads and outbound sockets.
 * </ul>
 */
public final class DocumentParserWorker implements DocumentParser {
    public static final byte[] CRASH_SENTINEL = "MAZEWALL-CRASH-DEMO".getBytes(StandardCharsets.UTF_8);
    public static final byte[] TIMEOUT_SENTINEL = "MAZEWALL-TIMEOUT-DEMO".getBytes(StandardCharsets.UTF_8);
    public static final byte[] ESCAPE_SENTINEL = "MAZEWALL-ESCAPE-DEMO".getBytes(StandardCharsets.UTF_8);

    public DocumentParserWorker() {}

    @Override
    public ParsedDocument parseImage(PortalBlob input) {
        byte[] bytes = readAll(input);
        if (startsWith(bytes, CRASH_SENTINEL)) {
            Runtime.getRuntime().halt(137);
        }
        if (startsWith(bytes, TIMEOUT_SENTINEL)) {
            try {
                Thread.sleep(30_000L);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
            throw new IllegalStateException("Timeout demo did not terminate worker");
        }
        if (startsWith(bytes, ESCAPE_SENTINEL)) {
            verifyContainmentBlocksEscape();
        }
        return parseWithScratch(bytes);
    }

    private static void verifyContainmentBlocksEscape() {
        String fsOutcome;
        try {
            Files.readString(Path.of("/etc/passwd"));
            throw new AssertionError("CONTAINMENT_BROKEN: /etc/passwd read succeeded");
        } catch (IOException | SecurityException denied) {
            fsOutcome = denied.getClass().getSimpleName();
        }
        String netOutcome;
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress("127.0.0.1", 1), 500);
            throw new AssertionError("CONTAINMENT_BROKEN: outbound socket connect succeeded");
        } catch (IOException | SecurityException denied) {
            netOutcome = denied.getClass().getSimpleName();
        } catch (LinkageError denied) {
            Throwable cause = denied.getCause();
            if (cause instanceof IOException || cause instanceof SecurityException) {
                netOutcome = denied.getClass().getSimpleName() + "(" + cause.getClass().getSimpleName() + ")";
            } else {
                throw denied;
            }
        }
        throw new IllegalArgumentException(
                "Containment blocked escape: fs=" + fsOutcome + " net=" + netOutcome);
    }

    private static ParsedDocument parseWithScratch(byte[] bytes) {
        if (bytes.length == 0) {
            throw new IllegalArgumentException("Empty image payload");
        }
        String tmpDir = System.getProperty("java.io.tmpdir");
        if (tmpDir == null || tmpDir.isBlank()) {
            throw new IllegalStateException("Missing java.io.tmpdir for PortalScratchPolicy.EphemeralDir");
        }
        Path scratchFile = null;
        try {
            scratchFile = Files.createTempFile(Path.of(tmpDir), "portal-doc-", ".bin");
            Files.write(scratchFile, bytes);
            long written = Files.size(scratchFile);
            try (ImageInputStream iis = ImageIO.createImageInputStream(scratchFile.toFile())) {
                if (iis == null) {
                    throw new IllegalArgumentException("Malformed or unsupported image payload");
                }
                Iterator<ImageReader> readers = ImageIO.getImageReaders(iis);
                if (!readers.hasNext()) {
                    throw new IllegalArgumentException("Malformed or unsupported image payload");
                }
                ImageReader reader = readers.next();
                try {
                    String format = reader.getFormatName().toLowerCase(Locale.ROOT);
                    reader.setInput(iis, true, true);
                    BufferedImage image = reader.read(0);
                    if (image == null) {
                        throw new IllegalArgumentException("Malformed or unsupported image payload");
                    }
                    String sha = HexFormat.of().formatHex(sha256().digest(bytes));
                    return new ParsedDocument(format, image.getWidth(), image.getHeight(), sha, written);
                } finally {
                    reader.dispose();
                }
            }
        } catch (IOException ioFailure) {
            throw new IllegalArgumentException("Malformed or unsupported image payload", ioFailure);
        } finally {
            if (scratchFile != null) {
                try {
                    Files.deleteIfExists(scratchFile);
                } catch (IOException cleanupIgnored) {
                    // Worker scratch directory is deleted wholesale on worker retirement.
                }
            }
        }
    }

    private static byte[] readAll(PortalBlob input) {
        try (InputStream stream = input.asInputStream()) {
            return stream.readAllBytes();
        } catch (IOException ioFailure) {
            throw new IllegalArgumentException("Failed to read PortalBlob payload", ioFailure);
        }
    }

    private static boolean startsWith(byte[] data, byte[] prefix) {
        return data.length >= prefix.length && Arrays.equals(data, 0, prefix.length, prefix, 0, prefix.length);
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException missing) {
            throw new IllegalStateException("SHA-256 unavailable", missing);
        }
    }
}
