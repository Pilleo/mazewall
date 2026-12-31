package demo.corridor;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardOpenOption;
import java.util.Set;
import java.util.concurrent.Callable;

/**
 * Pure-JDK target workload for the zero-eBPF Live Corridor demo.
 *
 * <p>Intentionally contains ZERO {@code dev.mazewall.*} imports so the packaged
 * {@code report-reader.jar} models an ordinary untrusted application artifact.
 */
public final class ReportReaderApp {
    public static final String REPORT_FILE_NAME = "report.txt";
    public static final String ESCAPE_LINK_NAME = "escape-link.txt";

    private ReportReaderApp() {}

    public enum Mode {
        READ_REPORT,
        READ_REPORT_NOFOLLOW,
        UNENROLLED_HELPER,
        OUTSIDE_ROOT,
        SYMLINK_ESCAPE,
    }

    public record Request(Mode mode, Path reportsDir, Path secretOutsideFile) {}

    /**
     * Concrete non-lambda {@link Callable} enrolled as the Live Corridor entry method.
     * Avoids lambdas and synthetic bridge methods so corridor stack frames remain stable.
     */
    public static final class EnrolledReportOperation implements Callable<Object> {
        private final Request request;
        private final Callable<Object> seedDelegate;

        public EnrolledReportOperation(Request request) {
            this.request = request;
            this.seedDelegate = null;
        }

        private EnrolledReportOperation(Callable<Object> seedDelegate) {
            this.request = null;
            this.seedDelegate = seedDelegate;
        }

        @Override
        public Object call() throws Exception {
            if (seedDelegate != null) {
                return seedDelegate.call();
            }
            Path reportFile = request.reportsDir().resolve(REPORT_FILE_NAME);
            return switch (request.mode()) {
                case READ_REPORT -> readReport(reportFile);
                case READ_REPORT_NOFOLLOW -> readReportNoFollow(reportFile);
                case UNENROLLED_HELPER -> UnenrolledSneakyHelper.steal(reportFile);
                case OUTSIDE_ROOT -> readReport(request.secretOutsideFile());
                case SYMLINK_ESCAPE -> readReport(request.reportsDir().resolve(ESCAPE_LINK_NAME));
            };
        }
    }

    /**
     * Helper class intentionally NOT enrolled in any approved corridor.
     */
    public static final class UnenrolledSneakyHelper {
        private UnenrolledSneakyHelper() {}

        public static String steal(Path p) throws IOException {
            return Files.readString(p, StandardCharsets.UTF_8);
        }
    }

    private static final class OpenatSeedCallable implements Callable<Object> {
        private final Path dir;
        private final Path name;

        private OpenatSeedCallable(Path dir, Path name) {
            this.dir = dir;
            this.name = name;
        }

        @Override
        public Object call() throws Exception {
            return readReportViaOpenat(dir, name);
        }
    }

    public static String readReport(Path path) throws IOException {
        try (FileChannel channel = FileChannel.open(path, StandardOpenOption.READ)) {
            return readAllUtf8(channel);
        }
    }

    public static String readReportNoFollow(Path path) throws IOException {
        try (FileChannel channel = FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            return readAllUtf8(channel);
        }
    }

    public static String readReportViaOpenat(Path dir, Path name) throws IOException {
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir)) {
            if (!(stream instanceof SecureDirectoryStream<Path> secure)) {
                throw new IOException("Expected SecureDirectoryStream on Linux for " + dir);
            }
            try (SeekableByteChannel channel = secure.newByteChannel(name, Set.of(StandardOpenOption.READ))) {
                return readAllUtf8(channel);
            }
        }
    }

    private static String readAllUtf8(SeekableByteChannel channel) throws IOException {
        long size = channel.size();
        if (size < 0 || size > Integer.MAX_VALUE) {
            throw new IOException("Unsupported report size: " + size);
        }
        ByteBuffer buffer = ByteBuffer.allocate((int) size);
        while (buffer.hasRemaining()) {
            int read = channel.read(buffer);
            if (read < 0) {
                break;
            }
        }
        buffer.flip();
        byte[] bytes = new byte[buffer.remaining()];
        buffer.get(bytes);
        return new String(bytes, StandardCharsets.UTF_8);
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 3 || !"seed".equals(args[0])) {
            throw new IllegalArgumentException("usage: seed <reportsDir> <secretOutsideFile>");
        }
        Path reportsDir = Path.of(args[1]).toRealPath();
        Path secretOutsideFile = Path.of(args[2]);
        Path reportName = Path.of(REPORT_FILE_NAME);

        // Route all three opens through EnrolledReportOperation#call so corridor-seed
        // observes both OPEN0 (regular + NOFOLLOW) and OPENAT0 (SecureDirectoryStream) corridors.
        new EnrolledReportOperation(new Request(Mode.READ_REPORT, reportsDir, secretOutsideFile)).call();
        new EnrolledReportOperation(new Request(Mode.READ_REPORT_NOFOLLOW, reportsDir, secretOutsideFile)).call();
        new EnrolledReportOperation(new OpenatSeedCallable(reportsDir, reportName)).call();
    }
}
