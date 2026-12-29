import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.util.EnumSet;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

public final class StackSlotAgentWorkload {
    private StackSlotAgentWorkload() {}

    public static void main(String[] args) throws Exception {
        Path root = Files.createTempDirectory("mw-stack-slot-workload-");
        try {
            exerciseFilesystem(root);
            exerciseClassicFileIo(root);
            exerciseLoopbackNetwork();
            exerciseUdpDatagram();
            exerciseUnixDomainSocket(root);
            exerciseSubprocess();
            exerciseMissingFileErrno(root);
            exercisePlatformAndVirtualThreads(root);
            System.out.println("stack-slot-workload: status=PASS");
        } finally {
            deleteRecursively(root);
        }
    }

    private static void exerciseFilesystem(Path root) throws IOException {
        Path subDir = root.resolve("sub");
        Files.createDirectory(subDir); // mkdir0

        Path fileA = subDir.resolve("a.txt");
        Files.writeString(fileA, "mazewall-stack-slot"); // open0 / openat0
        String content = Files.readString(fileA);
        if (!"mazewall-stack-slot".equals(content)) {
            throw new AssertionError("unexpected content: " + content);
        }

        // chmod0
        Set<PosixFilePermission> perms = EnumSet.of(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE);
        Files.setPosixFilePermissions(fileA, perms);

        // rename0
        Path fileB = subDir.resolve("b.txt");
        Files.move(fileA, fileB);
        if (!Files.exists(fileB) || Files.exists(fileA)) {
            throw new AssertionError("rename0 failed");
        }

        // unlink0 & rmdir0
        Files.delete(fileB);
        Files.delete(subDir);
    }

    private static void exerciseClassicFileIo(Path root) throws IOException {
        Path classicFile = root.resolve("classic.bin");
        byte[] payload = "fis-fos-raf".getBytes(StandardCharsets.UTF_8);

        // FileOutputStream.open0
        try (FileOutputStream fos = new FileOutputStream(classicFile.toFile(), false)) {
            fos.write(payload);
        }

        // FileInputStream.open0
        try (FileInputStream fis = new FileInputStream(classicFile.toFile())) {
            byte[] read = fis.readAllBytes();
            if (!new String(read, StandardCharsets.UTF_8).equals("fis-fos-raf")) {
                throw new AssertionError("FileInputStream mismatch");
            }
        }

        // RandomAccessFile.open0
        try (RandomAccessFile raf = new RandomAccessFile(classicFile.toFile(), "rw")) {
            raf.seek(0);
            byte[] buf = new byte[payload.length];
            raf.readFully(buf);
            if (!new String(buf, StandardCharsets.UTF_8).equals("fis-fos-raf")) {
                throw new AssertionError("RandomAccessFile mismatch");
            }
        }

        Files.delete(classicFile);
    }

    private static void exerciseLoopbackNetwork() throws IOException {
        InetAddress loopback = InetAddress.getLoopbackAddress();
        try (ServerSocket server = new ServerSocket()) {
            server.bind(new InetSocketAddress(loopback, 0)); // bind0
            int port = server.getLocalPort();
            try (Socket client = new Socket()) {
                client.connect(new InetSocketAddress(loopback, port), 5000); // connect0
                try (Socket accepted = server.accept()) {
                    client.getOutputStream().write(0x42);
                    int b = accepted.getInputStream().read();
                    if (b != 0x42) {
                        throw new AssertionError("loopback echo mismatch: " + b);
                    }
                }
            }
        }
    }

    private static void exerciseUdpDatagram() throws IOException {
        InetAddress loopback = InetAddress.getLoopbackAddress();
        try (DatagramChannel rx = DatagramChannel.open();
             DatagramChannel tx = DatagramChannel.open()) {
            rx.bind(new InetSocketAddress(loopback, 0));
            InetSocketAddress dst = (InetSocketAddress) rx.getLocalAddress();
            tx.send(ByteBuffer.wrap(new byte[] {0x55}), dst); // DatagramChannelImpl.send0
            ByteBuffer buf = ByteBuffer.allocate(4);
            rx.receive(buf);
            buf.flip();
            if (buf.remaining() != 1 || buf.get() != 0x55) {
                throw new AssertionError("UDP datagram echo mismatch");
            }
        }
    }

    private static void exerciseUnixDomainSocket(Path root) throws IOException {
        Path sockPath = root.resolve("mw.sock");
        UnixDomainSocketAddress addr = UnixDomainSocketAddress.of(sockPath);
        try (ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
            server.bind(addr); // UnixDomainSockets.bind0
            try (SocketChannel client = SocketChannel.open(StandardProtocolFamily.UNIX)) {
                client.connect(addr); // UnixDomainSockets.connect0
                try (SocketChannel accepted = server.accept()) { // Net.accept
                    client.write(ByteBuffer.wrap(new byte[] {0x33}));
                    ByteBuffer buf = ByteBuffer.allocate(1);
                    if (accepted.read(buf) != 1 || buf.get(0) != 0x33) {
                        throw new AssertionError("AF_UNIX echo mismatch");
                    }
                }
            }
        } finally {
            Files.deleteIfExists(sockPath);
        }
    }

    private static void exerciseSubprocess() throws Exception {
        ProcessBuilder pb = new ProcessBuilder("/bin/true"); // forkAndExec
        Process p = pb.start();
        if (!p.waitFor(10, TimeUnit.SECONDS) || p.exitValue() != 0) {
            throw new AssertionError("subprocess /bin/true failed");
        }
    }

    private static void exerciseMissingFileErrno(Path root) throws IOException {
        Path missing = root.resolve("does-not-exist-mw.bin");
        try {
            Files.readAllBytes(missing);
            throw new AssertionError("expected NoSuchFileException");
        } catch (NoSuchFileException expected) {
            // errno == ENOENT preserved across wrapper boundary.
        }
    }

    private static void exercisePlatformAndVirtualThreads(Path root) throws Exception {
        int platformCount = 4;
        int virtualCount = 8;
        CountDownLatch done = new CountDownLatch(platformCount + virtualCount);
        AtomicReference<Throwable> failure = new AtomicReference<>();

        Runnable task = () -> {
            try {
                Path p = Files.createTempFile(root, "thr-", ".tmp");
                Files.writeString(p, "ok");
                String read = Files.readString(p);
                if (!"ok".equals(read)) {
                    throw new AssertionError("thread file mismatch: " + read);
                }
                Files.delete(p);
            } catch (Throwable t) {
                failure.compareAndSet(null, t);
            } finally {
                done.countDown();
            }
        };

        for (int i = 0; i < platformCount; i++) {
            Thread.ofPlatform().name("mw-platform-" + i).start(task);
        }
        for (int i = 0; i < virtualCount; i++) {
            Thread.ofVirtual().name("mw-virtual-" + i).start(task);
        }

        if (!done.await(15, TimeUnit.SECONDS)) {
            throw new AssertionError("timed out waiting for worker threads");
        }
        if (failure.get() != null) {
            throw new RuntimeException("worker thread failed", failure.get());
        }
    }

    private static void deleteRecursively(Path path) throws IOException {
        if (!Files.exists(path)) {
            return;
        }
        if (Files.isDirectory(path)) {
            try (var stream = Files.list(path)) {
                for (Path child : stream.toList()) {
                    deleteRecursively(child);
                }
            }
        }
        Files.deleteIfExists(path);
    }
}
