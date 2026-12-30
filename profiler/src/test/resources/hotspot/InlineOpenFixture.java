import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;

/** Marked ordinary Java opens; compiler evidence is a later acceptance gate. */
public final class InlineOpenFixture {
    private static volatile long checksum;

    public static void main(String[] args) throws Exception {
        if (args.length != 2 && args.length != 3) throw new IllegalArgumentException("usage: <root> <gate> [finish]");
        Path root = Path.of(args[0]);
        Path gate = Path.of(args[1]);
        Files.createDirectories(root);
        Path a = root.resolve("mw-inline-open-A");
        Path b = root.resolve("mw-inline-open-B");
        Files.write(a, new byte[] {1});
        Files.write(b, new byte[] {2});
        System.out.println("ready " + ProcessHandle.current().pid());
        while (!Files.exists(gate)) pauseMillis(20L);
        for (int i = 0; i < 200; i++) {
            pathA(a);
            pathB(b);
            pauseMillis(20L);
        }
        System.out.println("completed " + checksum);
        if (args.length == 3) while (!Files.exists(Path.of(args[2]))) pauseMillis(20L);
    }

    private static void pauseMillis(long ms) throws InterruptedException {
        LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(ms));
        if (Thread.interrupted()) throw new InterruptedException();
    }

    private static void pathA(Path path) throws Exception { sharedLeaf(path); }
    private static void pathB(Path path) throws Exception { sharedLeaf(path); }
    private static void sharedLeaf(Path path) throws Exception {
        try (var in = Files.newInputStream(path)) { checksum += in.read(); }
    }
}
