package com.example.mazewall.confined;

import java.io.IOException;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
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
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * Probe driver executed under libmazewall_manifest_probe.so to resolve libnio PLT slots and emit
 * Manifest v2, kept outside io.mazewall.* so modular -cp isolation is proven.
 */
public final class LiveCorridorProbeDriver {
    public enum Mode {
        OPEN0_ALLOWED,
        OPEN0_NOFOLLOW_ALLOWED,
        OPENAT0_DFD_DENIED,
        UNENROLLED_DENIED,
        OUTSIDE_DENIED,
        SYMLINK_DENIED,
        SYMLINK_NOFOLLOW_DENIED
    }

    public record Request(Mode mode, Path appDir, Path outsideFile) {}

    /** Enrolled helper NOT listed in corridors so Live Corridor rejects its open0 frame chain. */
    public static final class UnenrolledHelper {
        private UnenrolledHelper() {}

        public static String openUnenrolled(Path file) throws IOException {
            return readAll(FileChannel.open(file, StandardOpenOption.READ));
        }
    }

    /**
     * Reviewed Live Corridor operation callable submitted directly across 4 concurrent worker threads.
     * Implements Callable<Object> so javac emits no synthetic bridge call() method.
     */
    public static final class EnrolledOperation implements Callable<Object> {
        private final Request request;
        private final CountDownLatch barrier;

        public EnrolledOperation(Request request, CountDownLatch barrier) {
            this.request = request;
            this.barrier = barrier;
        }

        @Override
        public Object call() throws Exception {
            if (barrier != null) {
                barrier.countDown();
                if (!barrier.await(10, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("worker barrier timeout");
                }
            }
            Path allowed = request.appDir().resolve("allowed.txt");
            return switch (request.mode()) {
                case OPEN0_ALLOWED -> readAll(FileChannel.open(allowed, StandardOpenOption.READ));
                case OPEN0_NOFOLLOW_ALLOWED -> readAll(FileChannel.open(allowed, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS));
                case OPENAT0_DFD_DENIED -> {
                    try {
                        readViaOpenat(request.appDir(), allowed.getFileName());
                        yield "UNEXPECTED_ALLOW";
                    } catch (IOException expected) {
                        yield "DENIED_IO";
                    }
                }
                case UNENROLLED_DENIED -> {
                    try {
                        UnenrolledHelper.openUnenrolled(allowed);
                        yield "UNEXPECTED_ALLOW";
                    } catch (IOException expected) {
                        yield "DENIED_IO";
                    }
                }
                case OUTSIDE_DENIED -> {
                    try {
                        readAll(FileChannel.open(request.outsideFile(), StandardOpenOption.READ));
                        yield "UNEXPECTED_ALLOW";
                    } catch (IOException expected) {
                        yield "DENIED_IO";
                    }
                }
                case SYMLINK_DENIED -> {
                    try {
                        readAll(FileChannel.open(request.appDir().resolve("escape.txt"), StandardOpenOption.READ));
                        yield "UNEXPECTED_ALLOW";
                    } catch (IOException expected) {
                        yield "DENIED_IO";
                    }
                }
                case SYMLINK_NOFOLLOW_DENIED -> {
                    try {
                        readAll(FileChannel.open(request.appDir().resolve("escape.txt"), StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS));
                        yield "UNEXPECTED_ALLOW";
                    } catch (IOException expected) {
                        yield "DENIED_IO";
                    }
                }
            };
        }
    }

    public static void assertUntrustedBoundariesBlocked() {
        try {
            Linker.nativeLinker().downcallHandle(FunctionDescriptor.ofVoid());
            throw new AssertionError("untrusted -cp code must not obtain FFM downcallHandle");
        } catch (IllegalCallerException expected) {
            // Expected under --enable-native-access=io.mazewall.platform --illegal-native-access=deny
        }
        try {
            Class<?> bootstrap = Class.forName("io.mazewall.ffi.internal.LiveStackBootstrap");
            bootstrap.getDeclaredMethod("probe0").invoke(null);
            throw new AssertionError("untrusted -cp code must not access io.mazewall.ffi.internal");
        } catch (IllegalAccessException expected) {
            // Expected because io.mazewall.platform does not export io.mazewall.ffi.internal to unnamed modules
        } catch (ReflectiveOperationException unexpected) {
            throw new AssertionError("unexpected reflective failure", unexpected);
        }
    }

    private static String readViaOpenat(Path appDir, Path fileName) throws IOException {
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(appDir)) {
            if (!(stream instanceof SecureDirectoryStream<Path> secure)) {
                throw new IllegalStateException("expected SecureDirectoryStream on Linux");
            }
            try (SeekableByteChannel channel = secure.newByteChannel(fileName, Set.of(StandardOpenOption.READ))) {
                return readAll(channel);
            }
        }
    }

    private static String readAll(SeekableByteChannel channel) throws IOException {
        try (channel) {
            ByteBuffer buf = ByteBuffer.allocate(64);
            StringBuilder out = new StringBuilder();
            while (channel.read(buf) > 0) {
                buf.flip();
                out.append(StandardCharsets.UTF_8.decode(buf));
                buf.clear();
            }
            return out.toString();
        }
    }

    private static native void dump0();

    private LiveCorridorProbeDriver() {}

    public static void main(String[] args) throws Exception {
        // Resolve both open0 and openat0 lazy PLT slots in libnio.so before dumping Manifest v2.
        try (var in = Files.newInputStream(Path.of("/dev/null"))) {
            in.read();
        }
        Path appDir = Path.of("app");
        if (Files.isDirectory(appDir) && Files.isRegularFile(appDir.resolve("allowed.txt"))) {
            try (DirectoryStream<Path> dir = Files.newDirectoryStream(appDir)) {
                if (dir instanceof SecureDirectoryStream<Path> secure) {
                    try (SeekableByteChannel ch = secure.newByteChannel(Path.of("allowed.txt"), Set.of(StandardOpenOption.READ))) {
                        ch.read(ByteBuffer.allocate(8));
                    }
                }
            }
        }
        // Trigger libsyslookup.so and helper native library loads so Manifest v2 includes them.
        Linker.nativeLinker().defaultLookup().find("strlen");
        ProcessHandle.current().pid();
        java.lang.management.ManagementFactory.getRuntimeMXBean().getInputArguments();
        java.nio.channels.SocketChannel.open(java.net.StandardProtocolFamily.UNIX).close();
        for (String name : args) {
            Class.forName(name, false, ClassLoader.getSystemClassLoader());
        }
        dump0();
    }
}
