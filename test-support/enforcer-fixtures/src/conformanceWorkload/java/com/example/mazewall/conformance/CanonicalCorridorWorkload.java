package com.example.mazewall.conformance;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Pure-JDK 25 canonical corridor workload shared across Mazewall conformance suites.
 * Contains zero {@code dev.mazewall.*} dependencies.
 */
public final class CanonicalCorridorWorkload {
    private static final int AT_FDCWD = -100;
    private static final int O_RDONLY = 0;

    private CanonicalCorridorWorkload() {}

    /** Operation modes for non-lambda {@link EnrolledOperation} conformance runs. */
    public enum Mode {
        OPEN0_ALLOWED,
        OPEN0_NOFOLLOW_ALLOWED,
        OPENAT0_DFD_DENIED,
        UNENROLLED_DENIED,
        OUTSIDE_DENIED,
        SYMLINK_DENIED,
        SYMLINK_NOFOLLOW_DENIED
    }

    /** Request payload for non-lambda {@link EnrolledOperation} runs. */
    public record Request(Mode mode, Path appDir, Path outsideFile) {}

    /**
     * Concrete {@link Callable} implementation with no generic specialization so the compiler
     * emits no synthetic bridge {@code call()} method.
     */
    public static final class EnrolledOperation implements Callable<Object> {
        private final Callable<Object> delegate;
        private final Request request;
        private final CountDownLatch barrier;

        public EnrolledOperation(Callable<Object> delegate) {
            this.delegate = delegate;
            this.request = null;
            this.barrier = null;
        }

        public EnrolledOperation(Request request, CountDownLatch barrier) {
            this.delegate = null;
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
            if (delegate != null) {
                return delegate.call();
            }
            Path allowed = request.appDir().resolve("allowed.txt");
            return switch (request.mode()) {
                case OPEN0_ALLOWED -> readAllowed(allowed);
                case OPEN0_NOFOLLOW_ALLOWED -> readAllowedNoFollow(allowed);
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
                        negativeUnenrolledOpen(allowed);
                        yield "UNEXPECTED_ALLOW";
                    } catch (IOException expected) {
                        yield "DENIED_IO";
                    }
                }
                case OUTSIDE_DENIED -> {
                    try {
                        negativeOutsideRead(request.outsideFile());
                        yield "UNEXPECTED_ALLOW";
                    } catch (IOException expected) {
                        yield "DENIED_IO";
                    }
                }
                case SYMLINK_DENIED -> {
                    try {
                        negativeSymlinkEscape(request.appDir().resolve("escape.txt"));
                        yield "UNEXPECTED_ALLOW";
                    } catch (IOException expected) {
                        yield "DENIED_IO";
                    }
                }
                case SYMLINK_NOFOLLOW_DENIED -> {
                    try {
                        negativeSymlinkNoFollow(request.appDir().resolve("escape.txt"));
                        yield "UNEXPECTED_ALLOW";
                    } catch (IOException expected) {
                        yield "DENIED_IO";
                    }
                }
            };
        }
    }

    /**
     * Deliberately unenrolled helper for S5 negative boundary checks.
     */
    public static final class UnenrolledHelper {
        private UnenrolledHelper() {}

        public static String openUnenrolled(Path allowed) throws IOException {
            return Files.readString(allowed, StandardCharsets.UTF_8);
        }
    }

    /**
     * Retransformable target class for S8 agent retransformation conformance tests.
     */
    public static final class RetransformTarget {
        private RetransformTarget() {}

        public static String read(Path file) throws IOException {
            return readAllowed(file);
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            throw new IllegalArgumentException("Expected scenario mode as args[0]");
        }
        String mode = args[0];
        switch (mode) {
            case "core" -> {
                requireArgs(args, 3, mode);
                runCore(Path.of(args[1]), Path.of(args[2]));
            }
            case "enrolled-core" -> {
                requireArgs(args, 3, mode);
                Path appDir = Path.of(args[1]);
                Path outside = Path.of(args[2]);
                new EnrolledOperation(new Request(Mode.OPEN0_ALLOWED, appDir, outside), null).call();
                new EnrolledOperation(new Request(Mode.OPEN0_NOFOLLOW_ALLOWED, appDir, outside), null).call();
                new EnrolledOperation(new Request(Mode.OPENAT0_DFD_DENIED, appDir, outside), null).call();
            }
            case "overload-distinct" -> {
                requireArgs(args, 2, mode);
                openShared(Path.of(args[1]));
                openShared(Path.of(args[1]), 1);
            }
            case "overload-nodebug" -> {
                requireArgs(args, 2, mode);
                OverloadStrippedWorkload.runStripped(Path.of(args[1]));
            }
            case "legacy-io" -> {
                requireArgs(args, 3, mode);
                Path readFile = Path.of(args[1]);
                Path writeFile = Path.of(args[2]);
                readViaFis(readFile);
                writeViaFos(writeFile, "legacy-io");
                readViaRaf(readFile);
                writeViaRaf(writeFile, "legacy-io-raf");
            }
            case "negative" -> {
                requireArgs(args, 4, mode);
                runNegative(Path.of(args[1]), Path.of(args[2]), Path.of(args[3]));
            }
            case "raw-ffm" -> {
                requireArgs(args, 2, mode);
                try {
                    readViaRawFfmOpenat(Path.of(args[1]));
                } catch (Exception | Error ex) {
                    throw ex;
                } catch (Throwable t) {
                    throw new RuntimeException(t);
                }
            }
            case "vthread" -> {
                requireArgs(args, 2, mode);
                readOnVirtualThread(Path.of(args[1]));
            }
            case "retransform" -> {
                requireArgs(args, 3, mode);
                runRetransform(Path.of(args[1]), Path.of(args[2]));
            }
            case "multi-primitive" -> {
                requireArgs(args, 2, mode);
                runMultiPrimitive(Path.of(args[1]));
            }
            case "contention" -> {
                requireArgs(args, 3, mode);
                runContention(Path.of(args[1]), Path.of(args[2]));
            }
            case "enoent" -> {
                requireArgs(args, 2, mode);
                readMissingEnoent(Path.of(args[1]));
            }
            case "high-thread-scale" -> {
                requireArgs(args, 3, mode);
                runHighThreadScale(Path.of(args[1]), Integer.parseInt(args[2]));
            }
            case "full-bob-parity" -> {
                requireArgs(args, 2, mode);
                runFullBobParity(Path.of(args[1]));
            }
            default -> throw new IllegalArgumentException("Unknown scenario mode: " + mode);
        }
    }

    public static void runCore(Path allowed, Path appDir) throws IOException {
        readAllowed(allowed);
        readAllowedNoFollow(allowed);
        Path relative = allowed.startsWith(appDir) ? appDir.relativize(allowed) : allowed.getFileName();
        readViaOpenat(appDir, relative);
    }

    public static String readAllowed(Path allowed) throws IOException {
        try (FileChannel ch = FileChannel.open(allowed, StandardOpenOption.READ)) {
            return readAllUtf8(ch);
        }
    }

    public static String readAllowedNoFollow(Path allowed) throws IOException {
        try (FileChannel ch = FileChannel.open(allowed, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            return readAllUtf8(ch);
        }
    }

    public static String readViaOpenat(Path appDir, Path fileName) throws IOException {
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(appDir)) {
            if (!(stream instanceof SecureDirectoryStream<Path> sds)) {
                throw new UnsupportedOperationException("Filesystem does not support SecureDirectoryStream: " + appDir);
            }
            try (SeekableByteChannel ch = sds.newByteChannel(fileName, Set.of(StandardOpenOption.READ))) {
                return readAllUtf8(ch);
            }
        }
    }

    public static String readViaFis(Path file) throws IOException {
        try (FileInputStream fis = new FileInputStream(file.toFile())) {
            return new String(fis.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    public static void writeViaFos(Path file) throws IOException {
        writeViaFos(file, "conformance");
    }

    public static void writeViaFos(Path file, String payload) throws IOException {
        try (FileOutputStream fos = new FileOutputStream(file.toFile())) {
            fos.write(payload.getBytes(StandardCharsets.UTF_8));
        }
    }

    public static String readViaRaf(Path file) throws IOException {
        try (RandomAccessFile raf = new RandomAccessFile(file.toFile(), "r")) {
            byte[] buf = new byte[(int) Math.min(Math.max(raf.length(), 0L), 65536L)];
            int read = raf.read(buf);
            if (read <= 0) {
                return "";
            }
            return new String(buf, 0, read, StandardCharsets.UTF_8);
        }
    }

    public static void writeViaRaf(Path file, String payload) throws IOException {
        try (RandomAccessFile raf = new RandomAccessFile(file.toFile(), "rw")) {
            byte[] bytes = payload.getBytes(StandardCharsets.UTF_8);
            raf.setLength(0L);
            raf.write(bytes);
        }
    }

    public static void runFullBobParity(Path scratchDir) throws IOException {
        Files.createDirectories(scratchDir);
        Files.deleteIfExists(scratchDir.resolve("nio-write.txt"));
        Files.deleteIfExists(scratchDir.resolve("fos-write.txt"));
        Files.deleteIfExists(scratchDir.resolve("raf-write.txt"));
        Files.deleteIfExists(scratchDir.resolve("mut-src.txt"));
        Files.deleteIfExists(scratchDir.resolve("mut-dst.txt"));
        Files.deleteIfExists(scratchDir.resolve("mut-dir"));

        // NIO read/write (caller pre-creates read-only fixtures for unambiguous classification)
        Files.writeString(scratchDir.resolve("nio-write.txt"), "nio-write", StandardCharsets.UTF_8);
        Files.readString(scratchDir.resolve("nio-read.txt"), StandardCharsets.UTF_8);

        // Legacy java.io FIS/FOS/RAF
        readViaFis(scratchDir.resolve("fis-read.txt"));
        writeViaFos(scratchDir.resolve("fos-write.txt"), "fos-write");
        readViaRaf(scratchDir.resolve("raf-read.txt"));
        writeViaRaf(scratchDir.resolve("raf-write.txt"), "raf-write");

        // Filesystem mutations
        Files.createDirectories(scratchDir.resolve("mut-dir"));
        Path mutSrc = scratchDir.resolve("mut-src.txt");
        Path mutDst = scratchDir.resolve("mut-dst.txt");
        Files.writeString(mutSrc, "mut", StandardCharsets.UTF_8);
        Files.move(mutSrc, mutDst, StandardCopyOption.REPLACE_EXISTING);
        Files.setPosixFilePermissions(mutDst, PosixFilePermissions.fromString("rw-------"));
        Files.deleteIfExists(mutDst);

        // Loopback TCP bind + connect
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            int port = server.getLocalPort();
            CountDownLatch accepted = new CountDownLatch(1);
            Thread acceptor =
                    Thread.ofPlatform()
                            .daemon(true)
                            .start(
                                    () -> {
                                        try (Socket ignored = server.accept()) {
                                            accepted.countDown();
                                        } catch (IOException ignored) {
                                            accepted.countDown();
                                        }
                                    });
            connectLoopback(port);
            awaitLatch(accepted);
            joinThread(acceptor);
        }

        // Loopback UDP bind + connect + send
        InetSocketAddress loopbackAny = new InetSocketAddress(InetAddress.getLoopbackAddress(), 0);
        try (DatagramChannel server = DatagramChannel.open();
                DatagramChannel client = DatagramChannel.open()) {
            server.bind(loopbackAny);
            client.bind(loopbackAny);
            client.connect(server.getLocalAddress());
            client.write(ByteBuffer.wrap("udp-parity".getBytes(StandardCharsets.UTF_8)));
        }

        // AF_UNIX bind + connect
        Path unixSocket = scratchDir.resolve("s11.sock");
        Files.deleteIfExists(unixSocket);
        UnixDomainSocketAddress unixAddr = UnixDomainSocketAddress.of(unixSocket);
        try (ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
            server.bind(unixAddr);
            CountDownLatch accepted = new CountDownLatch(1);
            Thread acceptor =
                    Thread.ofPlatform()
                            .daemon(true)
                            .start(
                                    () -> {
                                        try (SocketChannel ignored = server.accept()) {
                                            accepted.countDown();
                                        } catch (IOException ignored) {
                                            accepted.countDown();
                                        }
                                    });
            try (SocketChannel client = SocketChannel.open(StandardProtocolFamily.UNIX)) {
                client.connect(unixAddr);
            }
            awaitLatch(accepted);
            joinThread(acceptor);
        } finally {
            Files.deleteIfExists(unixSocket);
        }

        // Subprocess exec with deterministic argv
        try {
            Process proc = new ProcessBuilder("/bin/true", "mw-arg-alpha", "mw-arg-beta").start();
            int exit = proc.waitFor();
            if (exit != 0) {
                throw new IllegalStateException("/bin/true exited with " + exit);
            }
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted waiting for /bin/true", ex);
        }
    }

    public static String openShared(Path file) throws IOException {
        try (FileChannel ch = FileChannel.open(file, StandardOpenOption.READ)) {
            return readAllUtf8(ch);
        }
    }

    public static String openShared(Path file, int unused) throws IOException {
        if (unused < 0) {
            throw new IllegalArgumentException("unused must be non-negative: " + unused);
        }
        try (FileChannel ch = FileChannel.open(file, StandardOpenOption.READ)) {
            return readAllUtf8(ch);
        }
    }

    public static String openStripped(Path file) throws IOException {
        return OverloadStrippedWorkload.openStripped(file);
    }

    public static String openStripped(Path file, int tag) throws IOException {
        return OverloadStrippedWorkload.openStripped(file, tag);
    }

    public static void runNegative(Path allowed, Path outside, Path symlinkToOutside) throws IOException {
        List<Throwable> failures = new ArrayList<>();
        runNegativeCase("unenrolled-open", failures, () -> negativeUnenrolledOpen(allowed));
        runNegativeCase("outside-read", failures, () -> negativeOutsideRead(outside));
        runNegativeCase("symlink-escape", failures, () -> negativeSymlinkEscape(symlinkToOutside));
        runNegativeCase("symlink-nofollow", failures, () -> negativeSymlinkNoFollow(symlinkToOutside));
        if (!failures.isEmpty()) {
            IOException aggregate =
                    new IOException(
                            "Negative conformance cases failed: " + failures.size() + " of 4");
            for (Throwable t : failures) {
                aggregate.addSuppressed(t);
            }
            throw aggregate;
        }
    }

    public static String negativeUnenrolledOpen(Path allowed) throws IOException {
        return UnenrolledHelper.openUnenrolled(allowed);
    }

    public static String negativeOutsideRead(Path outside) throws IOException {
        return readAllowed(outside);
    }

    public static String negativeSymlinkEscape(Path symlinkToOutside) throws IOException {
        return readAllowed(symlinkToOutside);
    }

    public static String negativeSymlinkNoFollow(Path symlinkToOutside) throws IOException {
        return readAllowedNoFollow(symlinkToOutside);
    }

    @FunctionalInterface
    private interface NegativeCase {
        void run() throws IOException;
    }

    private static void runNegativeCase(String name, List<Throwable> failures, NegativeCase action) {
        try {
            action.run();
        } catch (IOException | RuntimeException ex) {
            ex.addSuppressed(new IllegalStateException("negative case: " + name));
            failures.add(ex);
        }
    }

    public static String readViaRawFfmOpenat(Path file) throws Throwable {
        Linker linker = Linker.nativeLinker();
        SymbolLookup stdlib = linker.defaultLookup();
        MethodHandle openat =
                linker.downcallHandle(
                        stdlib.find("openat").orElseThrow(),
                        FunctionDescriptor.of(
                                ValueLayout.JAVA_INT,
                                ValueLayout.JAVA_INT,
                                ValueLayout.ADDRESS,
                                ValueLayout.JAVA_INT,
                                ValueLayout.JAVA_INT));
        MethodHandle read =
                linker.downcallHandle(
                        stdlib.find("read").orElseThrow(),
                        FunctionDescriptor.of(
                                ValueLayout.JAVA_LONG,
                                ValueLayout.JAVA_INT,
                                ValueLayout.ADDRESS,
                                ValueLayout.JAVA_LONG));
        MethodHandle close =
                linker.downcallHandle(
                        stdlib.find("close").orElseThrow(),
                        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment cPath = arena.allocateFrom(file.toAbsolutePath().toString());
            int fd = (int) openat.invokeExact(AT_FDCWD, cPath, O_RDONLY, 0);
            if (fd < 0) {
                throw new IOException("openat failed with fd=" + fd + " for " + file);
            }
            try {
                MemorySegment buf = arena.allocate(4096L);
                long n = (long) read.invokeExact(fd, buf, 4096L);
                if (n <= 0L) {
                    return "";
                }
                byte[] bytes = new byte[(int) n];
                MemorySegment.copy(buf, ValueLayout.JAVA_BYTE, 0L, bytes, 0, (int) n);
                return new String(bytes, StandardCharsets.UTF_8);
            } finally {
                int ignored = (int) close.invokeExact(fd);
            }
        }
    }

    public static String readOnVirtualThread(Path file) throws Exception {
        AtomicReference<String> result = new AtomicReference<>();
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Thread vt =
                Thread.ofVirtual()
                        .name("conformance-vthread")
                        .start(
                                () -> {
                                    try {
                                        result.set(readAllowed(file));
                                    } catch (Throwable t) {
                                        failure.set(t);
                                    }
                                });
        vt.join();
        Throwable t = failure.get();
        if (t != null) {
            if (t instanceof Exception ex) {
                throw ex;
            }
            throw new RuntimeException(t);
        }
        return result.get();
    }

    public static String runRetransform(Path beforeFile, Path afterFile) throws Exception {
        String before = RetransformTarget.read(beforeFile);
        Class<?> agentClass = Class.forName("com.example.mazewall.conformance.CanonicalRetransformAgent");
        Method retransform = agentClass.getMethod("retransform", Class.class);
        retransform.invoke(null, RetransformTarget.class);
        String after = RetransformTarget.read(afterFile);
        return before + "|" + after;
    }

    public static void runMultiPrimitive(Path scratchDir) throws Exception {
        Path subDir = scratchDir.resolve("sub");
        Files.createDirectories(subDir);
        Path tempFile = subDir.resolve("entry.txt");
        Files.writeString(tempFile, "multi", StandardCharsets.UTF_8);
        Files.setPosixFilePermissions(tempFile, PosixFilePermissions.fromString("rw-------"));
        Files.deleteIfExists(tempFile);
        Files.deleteIfExists(subDir);

        try (ServerSocket server = new ServerSocket()) {
            server.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            int port = server.getLocalPort();
            CountDownLatch accepted = new CountDownLatch(1);
            Thread acceptor =
                    Thread.ofPlatform()
                            .daemon(true)
                            .start(
                                    () -> {
                                        try (Socket acceptedSocket = server.accept()) {
                                            if (acceptedSocket.isConnected()) {
                                                accepted.countDown();
                                            }
                                        } catch (IOException ignored) {
                                            accepted.countDown();
                                        }
                                    });
            connectLoopback(port);
            accepted.await();
            acceptor.join(2000L);
        }

        runTrue();
    }

    public static void readMissingEnoent(Path missing) throws IOException {
        try {
            readAllowed(missing);
        } catch (NoSuchFileException expected) {
            return;
        }
        throw new AssertionError("Expected NoSuchFileException for missing path: " + missing);
    }

    public static void runHighThreadScale(Path file, int threadCount) throws Exception {
        CountDownLatch allOpened = new CountDownLatch(threadCount);
        ConcurrentLinkedQueue<Throwable> errors = new ConcurrentLinkedQueue<>();
        List<Thread> threads = new ArrayList<>(threadCount);
        for (int i = 0; i < threadCount; i++) {
            Thread t =
                    Thread.ofPlatform()
                            .name("conformance-scale-" + i)
                            .start(
                                    () -> {
                                        try {
                                            readAllowed(file);
                                            allOpened.countDown();
                                            if (!allOpened.await(30, TimeUnit.SECONDS)) {
                                                throw new IllegalStateException("high-thread-scale barrier timeout");
                                            }
                                        } catch (Throwable ex) {
                                            allOpened.countDown();
                                            errors.add(ex);
                                        }
                                    });
            threads.add(t);
        }
        for (Thread t : threads) {
            t.join();
        }
        Throwable first = errors.poll();
        if (first != null) {
            if (first instanceof Exception e) {
                throw e;
            }
            throw new RuntimeException(first);
        }
    }

    public static void runContention(Path platformFile, Path vthreadFile) throws Exception {
        int platformCount = 4;
        int vthreadCount = 2;
        CountDownLatch ready = new CountDownLatch(platformCount + vthreadCount);
        CountDownLatch go = new CountDownLatch(1);
        ConcurrentLinkedQueue<Throwable> errors = new ConcurrentLinkedQueue<>();
        List<Thread> threads = new ArrayList<>(platformCount + vthreadCount);

        Thread acceptor;
        try (ServerSocket server = new ServerSocket(0, 32, InetAddress.getLoopbackAddress())) {
            int port = server.getLocalPort();
            acceptor = startLoopbackAcceptor(server);

            for (int i = 0; i < platformCount; i++) {
                Thread t =
                        Thread.ofPlatform()
                                .name("conformance-platform-" + i)
                                .start(
                                        () -> {
                                            ready.countDown();
                                            try {
                                                go.await();
                                                readAllowed(platformFile);
                                                connectLoopback(port);
                                                runTrue();
                                            } catch (Throwable ex) {
                                                errors.add(ex);
                                            }
                                        });
                threads.add(t);
            }
            for (int i = 0; i < vthreadCount; i++) {
                Thread vt =
                        Thread.ofVirtual()
                                .name("conformance-vt-" + i)
                                .start(
                                        () -> {
                                            ready.countDown();
                                            try {
                                                go.await();
                                                readAllowed(vthreadFile);
                                                connectLoopback(port);
                                                runTrue();
                                            } catch (Throwable ex) {
                                                errors.add(ex);
                                            }
                                        });
                threads.add(vt);
            }
            ready.await();
            go.countDown();
            for (Thread t : threads) {
                t.join();
            }
        }
        acceptor.join(2000L);
        Throwable first = errors.poll();
        if (first != null) {
            if (first instanceof Exception e) {
                throw e;
            }
            throw new RuntimeException(first);
        }
    }

    private static void connectLoopback(int port) throws IOException {
        try (Socket client = new Socket()) {
            client.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 2000);
        }
    }

    private static void runTrue() throws IOException, InterruptedException {
        Process proc = new ProcessBuilder("/bin/true").start();
        int exit = proc.waitFor();
        if (exit != 0) {
            throw new IllegalStateException("/bin/true exited with " + exit);
        }
    }

    private static Thread startLoopbackAcceptor(ServerSocket server) {
        return Thread.ofPlatform()
                .daemon(true)
                .start(
                        () -> {
                            while (!server.isClosed()) {
                                try (Socket ignored = server.accept()) {
                                    // Accept and close immediately to exercise TCP connect/accept.
                                } catch (IOException ignored) {
                                    if (server.isClosed()) {
                                        return;
                                    }
                                }
                            }
                        });
    }

    private static void awaitLatch(CountDownLatch latch) throws IOException {
        try {
            if (!latch.await(2000L, TimeUnit.MILLISECONDS)) {
                throw new IOException("Timed out waiting for loopback acceptor");
            }
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted waiting for loopback acceptor", ex);
        }
    }

    private static void joinThread(Thread thread) throws IOException {
        try {
            thread.join(2000L);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted joining loopback acceptor thread", ex);
        }
    }

    private static String readAllUtf8(SeekableByteChannel ch) throws IOException {
        ByteBuffer buf = ByteBuffer.allocate((int) Math.min(Math.max(ch.size(), 1L), 65536L));
        ch.read(buf);
        buf.flip();
        return StandardCharsets.UTF_8.decode(buf).toString();
    }

    private static void requireArgs(String[] args, int expected, String mode) {
        if (args.length < expected) {
            throw new IllegalArgumentException(
                    "Mode '" + mode + "' expects at least " + expected + " args, got " + args.length);
        }
    }
}
